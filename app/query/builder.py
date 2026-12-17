"""Compilador DSL -> SQLAlchemy Core.

Garantías:
* Sólo se generan sentencias SELECT.
* Toda tabla/columna se resuelve contra el catálogo reflejado (y la allowlist de la conexión).
* Todo valor viaja como parámetro enlazado; los identificadores los cita el dialecto.
* Límites de complejidad para evitar consultas abusivas (OWASP API4).
"""
from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from sqlalchemy import Select, Table, and_, distinct, func, not_, or_, select
from sqlalchemy.sql.elements import ColumnElement, Label

from app.connectors.introspection import reflect_table
from app.core.config import get_settings
from app.core.errors import Unprocessable
from app.db.models import DbConnection
from app.query.schemas import (
    Aggregate,
    AndGroup,
    CompareOp,
    Condition,
    Filter,
    FilterOp,
    JoinType,
    NotGroup,
    OrGroup,
    QueryRequest,
    TableRef,
)

_NO_FULL_JOIN = {"mysql", "mariadb"}


@dataclass
class BuiltQuery:
    statement: Select
    limit: int
    offset: int
    tables: list[str]
    labels: list[str] = field(default_factory=list)


class QueryBuilder:
    def __init__(self, conn: DbConnection, req: QueryRequest) -> None:
        self.conn = conn
        self.req = req
        self.s = get_settings()
        self.aliases: dict[str, Any] = {}  # alias(lower) -> Alias de tabla
        self.alias_order: list[str] = []
        self.select_labels: dict[str, Label] = {}
        self._conditions = 0

    # ------------------------------------------------------------ tablas
    def _register(self, ref: TableRef) -> Any:
        table: Table = reflect_table(self.conn, ref.schema_, ref.table)
        alias = (ref.alias or ref.table).lower()
        if alias in self.aliases:
            raise Unprocessable(f"Alias duplicado: {alias}. Use 'alias' distintos para cada tabla")
        aliased = table.alias(ref.alias or ref.table)
        self.aliases[alias] = aliased
        self.alias_order.append(alias)
        return aliased

    def column(self, ref: str) -> ColumnElement:
        if "." in ref:
            alias, col = ref.split(".", 1)
            t = self.aliases.get(alias.lower())
            if t is None:
                raise Unprocessable(f"Alias desconocido: {alias}")
            c = _find_col(t, col)
            if c is None:
                raise Unprocessable(f"Columna desconocida: {ref}")
            return c
        matches = [c for a in self.alias_order if (c := _find_col(self.aliases[a], ref)) is not None]
        if not matches:
            raise Unprocessable(f"Columna desconocida: {ref}")
        if len(matches) > 1:
            raise Unprocessable(f"Columna ambigua: {ref}. Califíquela con alias.columna")
        return matches[0]

    # ------------------------------------------------------------ expresiones
    def _agg(self, agg: Aggregate, col: ColumnElement | None) -> ColumnElement:
        if agg == Aggregate.count:
            return func.count() if col is None else func.count(col)
        if col is None:
            raise Unprocessable("Agregado requiere columna")
        return {
            Aggregate.count_distinct: lambda: func.count(distinct(col)),
            Aggregate.sum: lambda: func.sum(col),
            Aggregate.avg: lambda: func.avg(col),
            Aggregate.min: lambda: func.min(col),
            Aggregate.max: lambda: func.max(col),
        }[agg]()

    def _filter(self, f: Filter, depth: int, allow_agg: bool) -> ColumnElement:
        if depth > self.s.query_max_filter_depth:
            raise Unprocessable(f"Anidamiento de filtros excede {self.s.query_max_filter_depth} niveles")
        if isinstance(f, AndGroup):
            return and_(*[self._filter(x, depth + 1, allow_agg) for x in f.and_])
        if isinstance(f, OrGroup):
            return or_(*[self._filter(x, depth + 1, allow_agg) for x in f.or_])
        if isinstance(f, NotGroup):
            return not_(self._filter(f.not_, depth + 1, allow_agg))
        assert isinstance(f, Condition)
        self._conditions += 1
        if self._conditions > self.s.query_max_conditions:
            raise Unprocessable(f"Demasiadas condiciones (máximo {self.s.query_max_conditions})")
        if f.agg and not allow_agg:
            raise Unprocessable("Los agregados sólo se permiten en 'having'")
        col = self.column(f.column)
        if f.agg:
            col = self._agg(f.agg, col)
        return self._condition(col, f)

    def _condition(self, col: ColumnElement, f: Condition) -> ColumnElement:
        op, v = f.op, f.value
        if isinstance(v, list) and len(v) > self.s.query_max_in_values:
            raise Unprocessable(f"Lista de valores excede {self.s.query_max_in_values} elementos")
        if f.value_column is not None:
            v = self.column(f.value_column)
        elif op not in _TEXT_OPS:
            # JSON sólo tiene texto/número/bool: se convierte al tipo real de la columna (fechas, decimales…)
            v = [_coerce(col, x) for x in v] if isinstance(v, list) else _coerce(col, v)
        ops = {
            FilterOp.eq: lambda: col == v,
            FilterOp.ne: lambda: col != v,
            FilterOp.gt: lambda: col > v,
            FilterOp.gte: lambda: col >= v,
            FilterOp.lt: lambda: col < v,
            FilterOp.lte: lambda: col <= v,
            FilterOp.in_: lambda: col.in_(v),
            FilterOp.not_in: lambda: col.not_in(v),
            FilterOp.between: lambda: col.between(v[0], v[1]),
            FilterOp.like: lambda: col.like(v),
            FilterOp.not_like: lambda: col.not_like(v),
            FilterOp.ilike: lambda: col.ilike(v),
            # autoescape: los comodines % y _ del valor se tratan como literales
            FilterOp.starts_with: lambda: col.startswith(v, autoescape=True),
            FilterOp.ends_with: lambda: col.endswith(v, autoescape=True),
            FilterOp.contains: lambda: col.contains(v, autoescape=True),
            FilterOp.is_null: lambda: col.is_(None),
            FilterOp.is_not_null: lambda: col.is_not(None),
        }
        if op in ops:
            return ops[op]()
        raise Unprocessable("Operador no soportado")  # pragma: no cover

    # ------------------------------------------------------------ compilación
    def build(self) -> BuiltQuery:
        req, s = self.req, self.s
        if len(req.joins) > s.query_max_joins:
            raise Unprocessable(f"Demasiados joins (máximo {s.query_max_joins})")
        if len(req.select) > s.query_max_select:
            raise Unprocessable(f"Demasiadas columnas en select (máximo {s.query_max_select})")

        base = self._register(req.source)
        from_clause = base
        for j in req.joins:
            if j.type == JoinType.full and self.conn.dialect in _NO_FULL_JOIN:
                raise Unprocessable("FULL JOIN no está soportado por MySQL/MariaDB")
            target = self._register(j)
            ops = {CompareOp.eq: "__eq__", CompareOp.ne: "__ne__", CompareOp.gt: "__gt__",
                   CompareOp.gte: "__ge__", CompareOp.lt: "__lt__", CompareOp.lte: "__le__"}
            onclause = and_(*[getattr(self.column(c.left), ops[c.op])(self.column(c.right)) for c in j.on])
            from_clause = from_clause.join(target, onclause, isouter=j.type == JoinType.left,
                                           full=j.type == JoinType.full)

        # SELECT
        columns: list[Label] = []
        has_agg = any(i.agg for i in req.select)
        plain_selected: list[ColumnElement] = []
        if not req.select:
            columns = [c.label(c.name) for c in base.columns]
        else:
            for item in req.select:
                col = None if item.column == "*" else self.column(item.column)
                expr = self._agg(item.agg, col) if item.agg else col
                if not item.agg:
                    plain_selected.append(col)
                default = (f"{item.agg.value}_{col.name}" if item.agg and col is not None
                           else ("count" if item.agg else col.name))
                columns.append(expr.label(item.alias or default))
        labels = [c.name for c in columns]
        dupes = {x for x in labels if labels.count(x) > 1}
        if dupes:
            raise Unprocessable(f"Nombres de columna duplicados en el resultado: {sorted(dupes)}. Use 'alias'")
        self.select_labels = {c.name.lower(): c for c in columns}

        stmt = select(*columns).select_from(from_clause)
        if req.distinct:
            stmt = stmt.distinct()
        if req.where is not None:
            stmt = stmt.where(self._filter(req.where, 1, allow_agg=False))

        group_cols = [self.column(g) for g in req.group_by]
        if group_cols:
            stmt = stmt.group_by(*group_cols)
        if has_agg or group_cols:
            grouped = {id(c) for c in group_cols}
            group_keys = {(str(c.table.name), c.name) for c in group_cols}
            for c in plain_selected:
                if id(c) not in grouped and (str(c.table.name), c.name) not in group_keys:
                    raise Unprocessable(f"La columna '{c.name}' debe estar en group_by o usar un agregado")
        if req.having is not None:
            if not (has_agg or group_cols):
                raise Unprocessable("'having' requiere group_by o agregados")
            stmt = stmt.having(self._filter(req.having, 1, allow_agg=True))

        for o in req.order_by:
            expr = self.select_labels.get(o.column.lower()) if "." not in o.column else None
            target = expr if expr is not None else self.column(o.column)
            if expr is not None and self.conn.dialect in ("mssql", "oracle"):
                target = expr.element  # algunos motores no aceptan alias en ORDER BY con expresiones
            ordered = target.desc() if o.direction == "desc" else target.asc()
            if o.nulls and self.conn.dialect in ("mssql", "mysql", "mariadb"):
                raise Unprocessable("'nulls first/last' no está soportado por este motor")
            if o.nulls == "first":
                ordered = ordered.nulls_first()
            elif o.nulls == "last":
                ordered = ordered.nulls_last()
            stmt = stmt.order_by(ordered)

        limit = min(req.limit or s.query_default_limit, s.query_max_limit)
        if req.offset and not req.order_by:
            raise Unprocessable("La paginación con 'offset' requiere 'order_by' para resultados deterministas")
        # Se pide una fila extra para detectar si el resultado está truncado
        stmt = stmt.limit(limit + 1).offset(req.offset or None)
        tables = [f"{t.element.schema + '.' if t.element.schema else ''}{t.element.name}"
                  for t in self.aliases.values()]
        return BuiltQuery(stmt, limit, req.offset, tables, labels)


_TEXT_OPS = {FilterOp.like, FilterOp.not_like, FilterOp.ilike, FilterOp.starts_with, FilterOp.ends_with,
             FilterOp.contains, FilterOp.is_null, FilterOp.is_not_null}


def _coerce(col: ColumnElement, value: Any) -> Any:
    """Convierte un valor JSON al tipo Python de la columna. Valores no convertibles => 422."""
    if value is None:
        return None
    try:
        pt = col.type.python_type
    except (NotImplementedError, AttributeError):
        return value
    try:
        if pt is dt.datetime and isinstance(value, str):
            return dt.datetime.fromisoformat(value)
        if pt is dt.date and isinstance(value, str):
            return dt.datetime.fromisoformat(value).date() if ("T" in value or " " in value) \
                else dt.date.fromisoformat(value)
        if pt is dt.time and isinstance(value, str):
            return dt.time.fromisoformat(value)
        if pt is Decimal and isinstance(value, int | float | str) and not isinstance(value, bool):
            return Decimal(str(value))
        if pt is int and isinstance(value, str | float) and not isinstance(value, bool):
            if isinstance(value, float) and not value.is_integer():
                raise ValueError
            return int(value)
        if pt is float and isinstance(value, str | int) and not isinstance(value, bool):
            return float(value)
        if pt is bool and isinstance(value, str):
            if value.lower() not in ("true", "false", "1", "0"):
                raise ValueError
            return value.lower() in ("true", "1")
        if pt is uuid.UUID and isinstance(value, str):
            return uuid.UUID(value)
        if pt is str and not isinstance(value, str):
            return str(value)
    except (ValueError, ArithmeticError):
        raise Unprocessable(f"Valor inválido para la columna '{getattr(col, 'name', '?')}' "
                            f"(se esperaba {pt.__name__})") from None
    return value


def _find_col(table: Any, name: str) -> ColumnElement | None:
    if name in table.c:
        return table.c[name]
    lname = name.lower()
    found = [c for c in table.c if c.name.lower() == lname]
    return found[0] if len(found) == 1 else None
