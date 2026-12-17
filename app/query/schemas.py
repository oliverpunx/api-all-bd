"""DSL JSON de consultas. Todo identificador se valida por patrón y luego contra el catálogo real.

El cliente NUNCA envía SQL: describe la consulta y el servidor la compila con SQLAlchemy Core
usando parámetros enlazados (bind parameters). Esto elimina la inyección SQL por diseño (OWASP A03).
"""
from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

# Identificador: letra/guion bajo inicial (Unicode permitido), luego letras, dígitos, _, $, #
IDENT_PATTERN = r"^[^\W\d][\w$#]*$"
COLREF_PATTERN = r"^([^\W\d][\w$#]*\.)?[^\W\d][\w$#]*$"

Ident = Annotated[str, StringConstraints(pattern=IDENT_PATTERN, max_length=128)]
ColumnRef = Annotated[str, StringConstraints(pattern=COLREF_PATTERN, max_length=257)]
Scalar = Union[Annotated[str, StringConstraints(max_length=4000)], int, float, bool, None]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False, frozen=True)


class JoinType(StrEnum):
    inner = "inner"
    left = "left"
    full = "full"


class CompareOp(StrEnum):
    eq = "eq"
    ne = "ne"
    gt = "gt"
    gte = "gte"
    lt = "lt"
    lte = "lte"


class FilterOp(StrEnum):
    eq = "eq"
    ne = "ne"
    gt = "gt"
    gte = "gte"
    lt = "lt"
    lte = "lte"
    in_ = "in"
    not_in = "not_in"
    between = "between"
    like = "like"
    not_like = "not_like"
    ilike = "ilike"
    starts_with = "starts_with"
    ends_with = "ends_with"
    contains = "contains"
    is_null = "is_null"
    is_not_null = "is_not_null"


class Aggregate(StrEnum):
    count = "count"
    count_distinct = "count_distinct"
    sum = "sum"
    avg = "avg"
    min = "min"
    max = "max"


class TableRef(_Strict):
    table: Ident = Field(description="Nombre de la tabla o vista")
    schema_: Ident | None = Field(None, alias="schema", description="Esquema (opcional)")
    alias: Ident | None = Field(None, description="Alias para referenciar columnas: alias.columna")


class JoinCondition(_Strict):
    left: ColumnRef
    op: CompareOp = CompareOp.eq
    right: ColumnRef


class Join(TableRef):
    type: JoinType = JoinType.inner
    on: list[JoinCondition] = Field(min_length=1, max_length=5)


class SelectItem(_Strict):
    column: ColumnRef | Literal["*"]
    agg: Aggregate | None = None
    alias: Ident | None = None

    @model_validator(mode="after")
    def _star(self) -> SelectItem:
        if self.column == "*" and self.agg != Aggregate.count:
            raise ValueError("'*' sólo puede usarse con agg='count'")
        return self


class Condition(_Strict):
    column: ColumnRef
    op: FilterOp
    value: Scalar | list[Scalar] = None
    value_column: ColumnRef | None = Field(None, description="Comparar contra otra columna en lugar de un valor")
    agg: Aggregate | None = Field(None, description="Sólo en 'having'")

    @model_validator(mode="after")
    def _check_value(self) -> Condition:
        op = self.op
        v = self.value
        if self.value_column is not None:
            if op not in (FilterOp.eq, FilterOp.ne, FilterOp.gt, FilterOp.gte, FilterOp.lt, FilterOp.lte):
                raise ValueError("value_column sólo admite operadores de comparación")
            if v is not None:
                raise ValueError("Use 'value' o 'value_column', no ambos")
            return self
        if op in (FilterOp.is_null, FilterOp.is_not_null):
            if v is not None:
                raise ValueError(f"'{op.value}' no admite valor")
        elif op in (FilterOp.in_, FilterOp.not_in):
            if not isinstance(v, list) or not v:
                raise ValueError(f"'{op.value}' requiere una lista no vacía")
        elif op == FilterOp.between:
            if not isinstance(v, list) or len(v) != 2 or None in v:
                raise ValueError("'between' requiere una lista de 2 valores no nulos")
        else:
            if isinstance(v, list):
                raise ValueError(f"'{op.value}' requiere un valor escalar")
            if v is None:
                raise ValueError(f"'{op.value}' requiere un valor; use is_null para nulos")
            if op in (FilterOp.like, FilterOp.not_like, FilterOp.ilike, FilterOp.starts_with,
                      FilterOp.ends_with, FilterOp.contains) and not isinstance(v, str):
                raise ValueError(f"'{op.value}' requiere un texto")
        return self


class AndGroup(_Strict):
    and_: list[Filter] = Field(alias="and", min_length=1, max_length=50)


class OrGroup(_Strict):
    or_: list[Filter] = Field(alias="or", min_length=1, max_length=50)


class NotGroup(_Strict):
    not_: Filter = Field(alias="not")


Filter = Union[Condition, AndGroup, OrGroup, NotGroup]
AndGroup.model_rebuild()
OrGroup.model_rebuild()
NotGroup.model_rebuild()


class OrderItem(_Strict):
    column: ColumnRef = Field(description="Columna (alias.columna) o alias definido en select")
    direction: Literal["asc", "desc"] = "asc"
    nulls: Literal["first", "last"] | None = None


class QueryRequest(_Strict):
    source: TableRef
    joins: list[Join] = Field(default_factory=list, max_length=20)
    select: list[SelectItem] = Field(default_factory=list, max_length=200,
                                     description="Vacío = todas las columnas de la tabla origen")
    distinct: bool = False
    where: Filter | None = None
    group_by: list[ColumnRef] = Field(default_factory=list, max_length=50)
    having: Filter | None = None
    order_by: list[OrderItem] = Field(default_factory=list, max_length=20)
    limit: int | None = Field(None, ge=1, description="Filas máximas (tope del servidor aplicado)")
    offset: int = Field(0, ge=0, le=1_000_000)
    output: Literal["objects", "arrays"] = "objects"

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [{
                "source": {"table": "orders", "alias": "o"},
                "joins": [{"type": "inner", "table": "customers", "alias": "c",
                           "on": [{"left": "o.customer_id", "right": "c.id"}]}],
                "select": [{"column": "c.name", "alias": "cliente"},
                           {"column": "o.total", "agg": "sum", "alias": "total"}],
                "where": {"and": [{"column": "o.status", "op": "in", "value": ["PAID", "SHIPPED"]},
                                  {"column": "o.created_at", "op": "gte", "value": "2026-01-01"}]},
                "group_by": ["c.name"],
                "having": {"column": "o.total", "agg": "sum", "op": "gt", "value": 1000},
                "order_by": [{"column": "total", "direction": "desc"}],
                "limit": 50,
            }]
        },
    )


class ColumnMeta(BaseModel):
    name: str
    type: str


class QueryResponse(BaseModel):
    columns: list[ColumnMeta]
    rows: list[dict[str, Any]] | list[list[Any]]
    row_count: int
    truncated: bool = Field(description="True si existen más filas que el límite aplicado")
    limit: int
    offset: int
    elapsed_ms: float


class QueryPreviewResponse(BaseModel):
    sql: str = Field(description="SQL generado con marcadores de parámetro (sin valores)")
    parameters: dict[str, str] = Field(description="Tipos de los parámetros enlazados (los valores no se devuelven)")
    dialect: str
    limit: int
