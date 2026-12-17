#!/usr/bin/env python3
"""Conversor SQL -> DSL JSON de DB Gateway API.

Traduce una consulta SELECT (Oracle, PostgreSQL, MySQL/MariaDB, SQL Server, SQLite) al DSL JSON que acepta
`POST /api/v1/connections/{id}/query`. Corre en el equipo del usuario: la API nunca recibe SQL.

Uso:
    python tools/sql2dsl.py consulta.sql --dialect oracle
    echo "SELECT ..." | python tools/sql2dsl.py - --dialect postgres
    python tools/sql2dsl.py consulta.sql -d oracle --api http://srv:8000 --connection <id>   # + SQL de la API
        (el token se lee de la variable de entorno DBG_TOKEN, nunca de la línea de comandos)

Códigos de salida: 0 = traducido · 2 = la consulta tiene partes que el DSL no admite (se listan) ·
                   3 = el JSON generado no pasa la validación del DSL · 4 = error llamando a la API.

Requiere: pip install sqlglot
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

try:
    import sqlglot
    from sqlglot import exp
    from sqlglot.dialects.dialect import Dialect
    from sqlglot.errors import ParseError
except ImportError:  # pragma: no cover
    sys.exit("Falta la dependencia sqlglot: pip install sqlglot")

DIALECTS = {
    "oracle": "oracle", "postgresql": "postgres", "postgres": "postgres", "mysql": "mysql",
    "mariadb": "mysql", "mssql": "tsql", "sqlserver": "tsql", "tsql": "tsql", "sqlite": "sqlite",
}

_COMPARE = {exp.EQ: "eq", exp.NEQ: "ne", exp.GT: "gt", exp.GTE: "gte", exp.LT: "lt", exp.LTE: "lte"}
_FLIP = {"eq": "eq", "ne": "ne", "gt": "lt", "gte": "lte", "lt": "gt", "lte": "gte"}
_AGG = {exp.Sum: "sum", exp.Avg: "avg", exp.Min: "min", exp.Max: "max", exp.Count: "count"}
_DATE_FUNCS = (exp.DateStrToDate, exp.StrToDate, exp.StrToTime, exp.TsOrDsToDate, exp.TimeStrToTime)


class Unsupported(Exception):
    """Una parte de la consulta no tiene equivalente en el DSL."""


@dataclass
class Result:
    dsl: dict[str, Any] | None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.dsl is not None and not self.errors


class _Converter:
    def __init__(self, dialect: str, lowercase: bool) -> None:
        self.dialect = dialect
        self.lowercase = lowercase
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.select_names: list[str | None] = []  # alias/columna de cada item del SELECT (para ORDER BY 2)
        self.select_aggs: dict[str, str] = {}     # sql del agregado -> alias (para ORDER BY SUM(x))

    # ------------------------------------------------------------ utilidades
    def _err(self, msg: str, node: exp.Expression | None = None) -> None:
        snippet = f" → `{node.sql(dialect=self.dialect)[:80]}`" if node is not None else ""
        self.errors.append(msg + snippet)

    def _ident(self, ident: exp.Identifier | str | None) -> str | None:
        if ident is None:
            return None
        if isinstance(ident, str):
            return ident.lower() if self.lowercase else ident
        name = ident.this
        return name if ident.quoted or not self.lowercase else name.lower()

    def _col(self, node: exp.Expression) -> str:
        if isinstance(node, exp.Paren):
            return self._col(node.this)
        if not isinstance(node, exp.Column) or isinstance(node.this, exp.Star):
            raise Unsupported("Se esperaba una columna (alias.columna)")
        if node.args.get("db") or node.args.get("catalog"):
            raise Unsupported("Use alias de tabla en lugar de esquema.tabla.columna")
        name = self._ident(node.this)
        table = self._ident(node.args.get("table"))
        return f"{table}.{name}" if table else name

    def _value(self, node: exp.Expression) -> Any:
        if isinstance(node, exp.Paren):
            return self._value(node.this)
        if isinstance(node, exp.Neg):
            v = self._value(node.this)
            if isinstance(v, int | float):
                return -v
            raise Unsupported("Valor negativo no numérico")
        if isinstance(node, exp.Literal):
            if node.is_string:
                return node.this
            text = node.this
            if text.lstrip("-").isdigit():
                return int(text)
            digits = len(text.replace("-", "").replace(".", "").lstrip("0"))
            return text if digits > 15 else float(text)  # el DSL convierte el texto a DECIMAL sin perder precisión
        if isinstance(node, exp.Boolean):
            return bool(node.this)
        if isinstance(node, exp.Null):
            return None
        if isinstance(node, exp.Cast) and isinstance(node.this, exp.Literal) and node.this.is_string:
            return node.this.this  # CAST('2026-01-01' AS DATE) / DATE '2026-01-01'
        if isinstance(node, _DATE_FUNCS) and isinstance(node.this, exp.Literal):
            return self._date_literal(node)
        raise Unsupported("Sólo se admiten valores literales (texto, número, fecha, booleano)")

    @staticmethod
    def _date_literal(node: exp.Expression) -> str:
        raw = node.this.this
        fmt_node = node.args.get("format")
        if fmt_node is None:
            return raw
        fmt = fmt_node.this
        for candidate in (fmt, fmt.replace(".%f", "")):
            try:
                parsed = dt.datetime.strptime(raw, candidate)
            except ValueError:
                continue
            has_time = any(t in candidate for t in ("%H", "%I", "%M", "%S"))
            return parsed.isoformat(sep="T") if has_time else parsed.date().isoformat()
        return raw  # el DSL validará el formato contra el tipo de la columna

    # ------------------------------------------------------------ expresiones
    def _agg(self, node: exp.Expression) -> tuple[str, str]:
        """Devuelve (columna, agregado)."""
        agg = _AGG[type(node)]
        inner = node.this
        if agg == "count":
            if isinstance(inner, exp.Star) or inner is None:
                return "*", "count"
            if isinstance(inner, exp.Distinct):
                cols = inner.expressions
                if len(cols) != 1:
                    raise Unsupported("COUNT(DISTINCT ...) admite una sola columna")
                return self._col(cols[0]), "count_distinct"
        elif isinstance(inner, exp.Distinct):
            raise Unsupported(f"{agg.upper()}(DISTINCT ...) no está soportado; sólo COUNT(DISTINCT col)")
        return self._col(inner), agg

    def _operand(self, node: exp.Expression, allow_agg: bool) -> dict[str, Any] | None:
        """Lado izquierdo de una condición: columna o (en HAVING) agregado. None si no lo es."""
        if isinstance(node, exp.Paren):
            return self._operand(node.this, allow_agg)
        if isinstance(node, exp.Column) and not isinstance(node.this, exp.Star):
            return {"column": self._col(node)}
        if type(node) in _AGG:
            if not allow_agg:
                raise Unsupported("Los agregados sólo se permiten en HAVING")
            col, agg = self._agg(node)
            return {"column": col, "agg": agg}
        return None

    def _condition(self, node: exp.Expression, allow_agg: bool = False) -> dict[str, Any]:
        if isinstance(node, exp.Paren):
            return self._condition(node.this, allow_agg)
        if isinstance(node, exp.And | exp.Or):
            key = "and" if isinstance(node, exp.And) else "or"
            items = [self._condition(x, allow_agg) for x in _flatten(node, type(node))]
            return {key: items}
        if isinstance(node, exp.Not):
            inner = node.this.this if isinstance(node.this, exp.Paren) else node.this
            if isinstance(inner, exp.In):
                return self._in(inner, allow_agg, negate=True)
            if isinstance(inner, exp.Is):
                return self._is(inner, allow_agg, negate=True)
            if isinstance(inner, exp.Like | exp.ILike):
                return self._like(inner, allow_agg, negate=True)
            return {"not": self._condition(node.this, allow_agg)}
        if type(node) in _COMPARE:
            return self._compare(node, allow_agg)
        if isinstance(node, exp.In):
            return self._in(node, allow_agg)
        if isinstance(node, exp.Between):
            left = self._need_operand(node.this, allow_agg)
            return left | {"op": "between", "value": [self._value(node.args["low"]), self._value(node.args["high"])]}
        if isinstance(node, exp.Like | exp.ILike):
            return self._like(node, allow_agg, negate=bool(node.args.get("negate")))
        if isinstance(node, exp.Is):
            return self._is(node, allow_agg)
        raise Unsupported("Condición no soportada (subconsultas, funciones o expresiones no tienen equivalente)")

    def _need_operand(self, node: exp.Expression, allow_agg: bool) -> dict[str, Any]:
        left = self._operand(node, allow_agg)
        if left is None:
            raise Unsupported("El lado izquierdo debe ser una columna; funciones y cálculos no tienen equivalente")
        return left

    def _compare(self, node: exp.Expression, allow_agg: bool) -> dict[str, Any]:
        op = _COMPARE[type(node)]
        a, b = node.this, node.expression
        left = self._operand(a, allow_agg)
        if left is None:  # literal a la izquierda: 100 < total  ->  total > 100
            left, a, b, op = self._operand(b, allow_agg), b, a, _FLIP[op]
            if left is None:
                raise Unsupported("La comparación debe involucrar al menos una columna")
        if isinstance(b, exp.Null):
            raise Unsupported("Use IS NULL / IS NOT NULL en lugar de = NULL")
        right_col = self._operand(b, allow_agg=False) if isinstance(b, exp.Column | exp.Paren) else None
        if right_col is not None:
            if "agg" in left:
                raise Unsupported("Comparar un agregado contra una columna no está soportado")
            return left | {"op": op, "value_column": right_col["column"]}
        return left | {"op": op, "value": self._value(b)}

    def _in(self, node: exp.In, allow_agg: bool, negate: bool = False) -> dict[str, Any]:
        if node.args.get("query") is not None:
            raise Unsupported("IN con subconsulta no está soportado; cree una vista con el JOIN equivalente")
        left = self._need_operand(node.this, allow_agg)
        values = [self._value(v) for v in node.expressions]
        if not values:
            raise Unsupported("IN requiere al menos un valor")
        return left | {"op": "not_in" if negate else "in", "value": values}

    def _is(self, node: exp.Is, allow_agg: bool, negate: bool = False) -> dict[str, Any]:
        if not isinstance(node.expression, exp.Null):
            raise Unsupported("Sólo se admite IS [NOT] NULL")
        return self._need_operand(node.this, allow_agg) | {"op": "is_not_null" if negate else "is_null"}

    def _like(self, node: exp.Expression, allow_agg: bool, negate: bool) -> dict[str, Any]:
        if node.args.get("escape") is not None:
            raise Unsupported("LIKE ... ESCAPE no está soportado; use contains/starts_with/ends_with")
        left = self._need_operand(node.this, allow_agg)
        value = self._value(node.expression)
        if not isinstance(value, str):
            raise Unsupported("LIKE requiere un texto")
        if isinstance(node, exp.ILike):
            if negate:
                raise Unsupported("NOT ILIKE no está soportado; use {\"not\": {... ilike ...}}")
            return left | {"op": "ilike", "value": value}
        return left | {"op": "not_like" if negate else "like", "value": value}

    # ------------------------------------------------------------ cláusulas
    def _table(self, node: exp.Expression) -> dict[str, Any]:
        if not isinstance(node, exp.Table) or not isinstance(node.this, exp.Identifier):
            raise Unsupported("Sólo se admiten tablas o vistas (no subconsultas ni funciones de tabla)")
        if node.args.get("catalog"):
            raise Unsupported("Los nombres con base de datos/catálogo (db.esquema.tabla) no están soportados")
        ref: dict[str, Any] = {"table": self._ident(node.this)}
        if node.args.get("db"):
            ref["schema"] = self._ident(node.args["db"])
        alias = node.args.get("alias")
        if alias is not None and alias.this is not None:
            ref["alias"] = self._ident(alias.this)
        return ref

    def _joins(self, joins: list[exp.Join], moved_to_where: list[dict]) -> list[dict[str, Any]]:
        out = []
        for j in joins:
            try:
                side, kind = (j.args.get("side") or "").upper(), (j.args.get("kind") or "").upper()
                if j.args.get("method") or kind in ("CROSS", "NATURAL") or (j.args.get("method") or "") == "NATURAL":
                    raise Unsupported("CROSS/NATURAL JOIN no están soportados; use JOIN ... ON")
                if side == "RIGHT":
                    raise Unsupported("RIGHT JOIN no existe en el DSL: invierta el orden de las tablas y use LEFT JOIN")
                if j.args.get("using"):
                    raise Unsupported("JOIN ... USING no está soportado; escríbalo como ON a.col = b.col")
                on = j.args.get("on")
                if on is None:
                    raise Unsupported("JOIN sin condición ON no está soportado")
                jtype = {"LEFT": "left", "FULL": "full"}.get(side, "inner")
                ref = self._table(j.this) | {"type": jtype}
                conds = []
                for part in _flatten(on, exp.And):
                    part = part.this if isinstance(part, exp.Paren) else part
                    if type(part) in _COMPARE and all(isinstance(x, exp.Column) for x in (part.this, part.expression)):
                        conds.append({"left": self._col(part.this), "op": _COMPARE[type(part)],
                                      "right": self._col(part.expression)})
                    elif jtype == "inner":  # en INNER JOIN filtrar en ON o en WHERE es equivalente
                        moved_to_where.append(self._condition(part))
                        self.warnings.append(f"Condición del ON de {ref['table']} movida a WHERE (equivalente en "
                                             f"INNER JOIN): `{part.sql(dialect=self.dialect)}`")
                    else:
                        raise Unsupported(f"En {jtype.upper()} JOIN el ON sólo admite comparaciones entre columnas")
                if not conds:
                    raise Unsupported("El ON debe comparar al menos una columna de cada tabla")
                if len(conds) > 5:
                    raise Unsupported("El DSL admite hasta 5 condiciones por JOIN")
                ref["on"] = conds
                out.append(ref)
            except Unsupported as e:
                self._err(str(e), j)
        return out

    def _select(self, items: list[exp.Expression], has_joins: bool) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in items:
            try:
                alias = None
                node = item
                if isinstance(node, exp.Alias):
                    alias, node = self._ident(node.args["alias"]), node.this
                if isinstance(node, exp.Star):
                    if len(items) > 1:
                        raise Unsupported("No combine * con otras columnas; liste las columnas")
                    if has_joins:
                        self.warnings.append("SELECT * con JOIN: el DSL devuelve sólo las columnas de la tabla "
                                             "origen. Liste las columnas si necesita las de otras tablas")
                    self.select_names.append(None)
                    return []
                if isinstance(node, exp.Column) and isinstance(node.this, exp.Star):
                    raise Unsupported("alias.* no está soportado; liste las columnas (vea GET /objects/{tabla})")
                if isinstance(node, exp.Window) or node.find(exp.Window):
                    raise Unsupported("Funciones de ventana (OVER) no están soportadas; use una vista")
                if type(node) in _AGG:
                    col, agg = self._agg(node)
                    entry = {"column": col, "agg": agg}
                    name = alias or (f"{agg}_{col.split('.')[-1]}" if col != "*" else "count")
                    self.select_aggs[node.sql(dialect=self.dialect).lower()] = name
                elif isinstance(node, exp.Column):
                    entry = {"column": self._col(node)}
                    name = alias or entry["column"].split(".")[-1]
                else:
                    raise Unsupported("Expresión no soportada en SELECT (funciones, CASE, cálculos o literales); "
                                      "créela en una vista")
                if alias:
                    entry["alias"] = alias
                self.select_names.append(name)
                out.append(entry)
            except Unsupported as e:
                self.select_names.append(None)
                self._err(str(e), item)
        return out

    def _order(self, order: exp.Order) -> list[dict[str, Any]]:
        null_ordering = Dialect.get_or_raise(self.dialect).NULL_ORDERING
        out = []
        for o in order.expressions:
            try:
                node, desc = o.this, bool(o.args.get("desc"))
                if isinstance(node, exp.Literal) and not node.is_string:  # ORDER BY 2
                    pos = int(node.this)
                    if not 1 <= pos <= len(self.select_names) or self.select_names[pos - 1] is None:
                        raise Unsupported(f"ORDER BY {pos} no corresponde a una columna traducible del SELECT")
                    col = self.select_names[pos - 1]
                elif type(node) in _AGG:
                    col = self.select_aggs.get(node.sql(dialect=self.dialect).lower())
                    if col is None:
                        raise Unsupported("ORDER BY con un agregado que no está en el SELECT; agréguelo con alias")
                else:
                    col = self._col(node)
                entry: dict[str, Any] = {"column": col, "direction": "desc" if desc else "asc"}
                default_first = {"nulls_are_small": not desc, "nulls_are_large": desc}.get(null_ordering, False)
                nulls_first = o.args.get("nulls_first")
                if nulls_first is not None and bool(nulls_first) != default_first:
                    entry["nulls"] = "first" if nulls_first else "last"
                out.append(entry)
            except Unsupported as e:
                self._err(str(e), o)
        return out

    def _limit(self, node: exp.Expression | None) -> int | None:
        if node is None:
            return None
        if isinstance(node, exp.Fetch):
            opts = node.args.get("limit_options")
            if opts is not None and (opts.args.get("percent") or opts.args.get("with_ties")):
                raise Unsupported("FETCH ... PERCENT / WITH TIES no están soportados")
            value = node.args.get("count")
        else:
            value = node.expression
        n = self._value(value) if value is not None else None
        if not isinstance(n, int) or n < 1:
            raise Unsupported("El límite debe ser un entero positivo")
        return n

    # ------------------------------------------------------------ principal
    def convert(self, sql: str) -> Result:
        try:
            statements = [s for s in sqlglot.parse(sql, read=self.dialect) if s is not None]
        except ParseError as e:
            return Result(None, [f"SQL inválido para el dialecto {self.dialect}: {str(e).splitlines()[0]}"])
        if len(statements) != 1:
            return Result(None, ["Envíe exactamente una sentencia SELECT"])
        tree = statements[0]
        if not isinstance(tree, exp.Select):
            kind = type(tree).__name__.upper()
            hint = " (cree una vista con el UNION)" if kind in ("UNION", "INTERSECT", "EXCEPT") else ""
            return Result(None, [f"Sólo se admiten consultas SELECT; recibido: {kind}{hint}"])
        if tree.args.get("with_") or tree.args.get("with"):
            self._err("WITH (CTE) no está soportado; cree una vista con esa lógica")
        for sub in tree.find_all(exp.Subquery):
            self._err("Subconsultas no están soportadas; use JOIN o una vista", sub)
            break
        for unsupported in ("connect", "pivots", "qualify", "windows", "laterals", "match", "into", "locks"):
            if tree.args.get(unsupported):
                self._err(f"Cláusula no soportada: {unsupported.upper()}")

        dsl: dict[str, Any] = {}
        from_ = tree.args.get("from_") or tree.args.get("from")
        if from_ is None:
            return Result(None, ["La consulta necesita FROM <tabla>"])
        try:
            dsl["source"] = self._table(from_.this)
        except Unsupported as e:
            self._err(str(e), from_.this)

        moved: list[dict] = []
        joins = self._joins(tree.args.get("joins") or [], moved)
        if joins:
            dsl["joins"] = joins
        select = self._select(tree.expressions, bool(tree.args.get("joins")))
        if select:
            dsl["select"] = select
        if tree.args.get("distinct"):
            if tree.args["distinct"].args.get("on"):
                self._err("DISTINCT ON no está soportado")
            dsl["distinct"] = True

        where_parts: list[dict] = []
        if tree.args.get("where") is not None:
            try:
                where_parts.append(self._condition(tree.args["where"].this))
            except Unsupported as e:
                self._err(str(e), tree.args["where"].this)
        where_parts.extend(moved)
        if len(where_parts) == 1:
            dsl["where"] = where_parts[0]
        elif where_parts:
            flat = []
            for p in where_parts:
                flat.extend(p["and"] if list(p) == ["and"] else [p])
            dsl["where"] = {"and": flat}

        if tree.args.get("group") is not None:
            group = []
            for g in tree.args["group"].expressions:
                try:
                    if isinstance(g, exp.Literal):
                        raise Unsupported("GROUP BY por posición no está soportado; use el nombre de la columna")
                    group.append(self._col(g))
                except Unsupported as e:
                    self._err(str(e), g)
            dsl["group_by"] = group
        if tree.args.get("having") is not None:
            try:
                dsl["having"] = self._condition(tree.args["having"].this, allow_agg=True)
            except Unsupported as e:
                self._err(str(e), tree.args["having"].this)
        if tree.args.get("order") is not None:
            order = self._order(tree.args["order"])
            if order:
                dsl["order_by"] = order
        try:
            limit = self._limit(tree.args.get("limit"))
            if limit:
                dsl["limit"] = limit
            offset = tree.args.get("offset")
            if offset is not None:
                n = self._value(offset.expression)
                if not isinstance(n, int) or n < 0:
                    raise Unsupported("OFFSET debe ser un entero >= 0")
                if n:
                    dsl["offset"] = n
                    if "order_by" not in dsl:
                        self._err("OFFSET requiere ORDER BY para paginar de forma determinista")
        except Unsupported as e:
            self._err(str(e))

        for node in tree.find_all(exp.Column):
            if node.name.lower() in ("rownum", "rowid") and not node.table:
                self._err("ROWNUM/ROWID no están soportados; use FETCH FIRST n ROWS ONLY (→ \"limit\")")
                break
        return Result(dsl, self.errors, self.warnings)


def _flatten(node: exp.Expression, kind: type) -> list[exp.Expression]:
    if isinstance(node, kind):
        return _flatten(node.this, kind) + _flatten(node.expression, kind)
    return [node]


def sql_to_dsl(sql: str, dialect: str = "oracle", lowercase: bool | None = None) -> Result:
    """Convierte una consulta SELECT al DSL JSON. `lowercase` (por defecto True en Oracle) pasa a minúsculas
    los identificadores sin comillas, como los espera SQLAlchemy en Oracle."""
    d = DIALECTS.get(dialect.lower())
    if d is None:
        raise ValueError(f"Dialecto no soportado: {dialect}. Use: {', '.join(sorted(set(DIALECTS)))}")
    if lowercase is None:
        lowercase = d == "oracle"
    return _Converter(d, lowercase).convert(sql)


def validate(dsl: dict[str, Any]) -> list[str]:
    """Valida contra el esquema real del DSL si el paquete `app` está disponible."""
    try:
        from pydantic import ValidationError

        from app.query.schemas import QueryRequest
    except Exception:  # noqa: BLE001 - herramienta usable fuera del repositorio
        return []
    try:
        QueryRequest.model_validate(dsl)
    except ValidationError as e:
        return [f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in e.errors()]
    return []


def preview_on_api(dsl: dict[str, Any], api: str, connection: str, token: str) -> dict[str, Any]:
    url = f"{api.rstrip('/')}/api/v1/connections/{connection}/query/preview"
    if not url.startswith(("http://", "https://")):
        raise ValueError("--api debe empezar con http:// o https://")
    req = urllib.request.Request(url, data=json.dumps(dsl).encode(), method="POST",  # noqa: S310
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310  # nosec B310
        return json.loads(resp.read())


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Convierte una consulta SQL SELECT al DSL JSON de DB Gateway API")
    p.add_argument("file", help="archivo .sql, o - para leer de la entrada estándar")
    p.add_argument("-d", "--dialect", default="oracle", help="oracle | postgresql | mysql | mariadb | mssql | sqlite")
    case = p.add_mutually_exclusive_group()
    case.add_argument("--lowercase", dest="lowercase", action="store_true", default=None,
                      help="identificadores sin comillas a minúsculas (por defecto en Oracle)")
    case.add_argument("--preserve-case", dest="lowercase", action="store_false")
    p.add_argument("--limit", type=int, help="agrega/reemplaza el limit del resultado")
    p.add_argument("--output", choices=["objects", "arrays"], help="formato de filas de la respuesta")
    p.add_argument("--compact", action="store_true", help="JSON en una sola línea")
    p.add_argument("--api", help="URL base de la API para obtener el SQL generado (query/preview)")
    p.add_argument("--connection", help="id de la conexión (con --api)")
    args = p.parse_args(argv)

    sql = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8").read()  # noqa: SIM115
    result = sql_to_dsl(sql, args.dialect, args.lowercase)
    for w in result.warnings:
        print(f"AVISO: {w}", file=sys.stderr)
    if not result.ok:
        for e in result.errors:
            print(f"NO TRADUCIBLE: {e}", file=sys.stderr)
        return 2
    dsl = result.dsl
    if args.limit:
        dsl["limit"] = args.limit
    if args.output:
        dsl["output"] = args.output
    problems = validate(dsl)
    if problems:
        for pr in problems:
            print(f"DSL INVÁLIDO: {pr}", file=sys.stderr)
        return 3
    print(json.dumps(dsl, ensure_ascii=False, indent=None if args.compact else 2))

    if args.api:
        token = os.environ.get("DBG_TOKEN")
        if not (args.connection and token):
            print("Con --api indique --connection y defina la variable de entorno DBG_TOKEN", file=sys.stderr)
            return 4
        try:
            out = preview_on_api(dsl, args.api, args.connection, token)
        except urllib.error.HTTPError as e:
            print(f"La API respondió {e.code}: {e.read().decode(errors='replace')[:500]}", file=sys.stderr)
            return 4
        except (urllib.error.URLError, ValueError) as e:
            print(f"No se pudo llamar a la API: {e}", file=sys.stderr)
            return 4
        print(f"\n-- SQL generado por la API ({out.get('dialect')}):\n{out.get('sql')}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
