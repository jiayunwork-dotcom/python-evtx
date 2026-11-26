#!/usr/bin/python
#    This file is part of python-evtx.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
"""
BinXML-level field extraction and querying.

The classic way to search an EVTX file is to render every record to XML
and then parse the text.  This module instead walks the BinXML node tree
and resolves substitution values directly, so a record that does not
match a query never has to be rendered to XML.

Two kinds of field are selectable:

  - direct child elements of the System element, addressed as
    ``System.<ElementName>`` (for example ``System.EventID``);
  - EventData/Data elements, selected by their Name attribute, addressed
    as ``EventData.<Name>`` (for example ``EventData.SubjectUserName``).

Values keep the type they have in the BinXML stream (see `TypedValue`):
integers stay integers, strings stay strings, and NULL substitutions are
exposed as explicit null values rather than empty strings.

A field that occurs more than once (several Data elements sharing a
Name) yields a list of values; a single-item comparison against such a
field is true when *any* of its values satisfies the comparison.

The structural description of a record's fields lives in its shared
template, not in the record.  That description (which substitution
index, or which inline constant, backs each field) is therefore parsed
once per template and cached on the owning ChunkHeader; per-record work
is reduced to resolving substitution indices.  Nothing derived from one
record's substitution values is ever stored in that cache, so records
sharing a template cannot observe each other's values, and the cache is
discarded together with the chunk it belongs to.
"""
from __future__ import absolute_import

import gc

from . import Nodes as e_nodes
from .BinaryParser import ParseException

# Parsed BinXML nodes hold parent<->child references and memoized result
# dicts, so a consumed record stays alive as cyclic garbage until the
# cyclic collector runs. When streaming a whole log without retaining the
# results, that garbage would otherwise accumulate with the record count;
# a full collection every GC_EVERY_RECORDS consumed records keeps the
# Python heap bounded regardless of log size. The interval is large
# relative to a collection's cost, so per-record throughput is unaffected.
GC_EVERY_RECORDS = 128


# ---------------------------------------------------------------------------
# typed values
# ---------------------------------------------------------------------------

# BinXML variant types that carry a plain machine integer and therefore
# support integer equality and ordering comparisons.
INTEGER_TYPE_CLASSES = (
    e_nodes.SignedByteTypeNode,
    e_nodes.UnsignedByteTypeNode,
    e_nodes.SignedWordTypeNode,
    e_nodes.UnsignedWordTypeNode,
    e_nodes.SignedDwordTypeNode,
    e_nodes.UnsignedDwordTypeNode,
    e_nodes.SignedQwordTypeNode,
    e_nodes.UnsignedQwordTypeNode,
)

STRING_TYPE_CLASSES = (e_nodes.StringTypeNode, e_nodes.WstringTypeNode)


def _build_type_id_map():
    """map each variant node class back to its BinXML NODE_TYPES id."""
    # the class names follow the convention <Name>Titlecase_TypeNode with
    # two historical spellings handled explicitly.
    special = {"BXML": e_nodes.BXmlTypeNode, "WSTRINGARRAY": e_nodes.WstringArrayTypeNode}
    mapping = {e_nodes.NullTypeNode: e_nodes.NODE_TYPES.NULL}
    for type_name, type_id in vars(e_nodes.NODE_TYPES).items():
        if not isinstance(type_id, int):
            continue
        if type_name in special:
            mapping[special[type_name]] = type_id
            continue
        class_name = "".join(part.capitalize() for part in type_name.lower().split("_")) + "TypeNode"
        cls = getattr(e_nodes, class_name, None)
        if cls is not None:
            mapping[cls] = type_id
    # dynamically generated fixed-width array classes
    for type_id, cls in e_nodes.ARRAY_TYPES.items():
        mapping[cls] = type_id
    return mapping


_TYPE_IDS = _build_type_id_map()


def type_id_of(node):
    """return the BinXML variant type id of a node, or -1 if unknown."""
    return _TYPE_IDS.get(type(node), -1)


class TypedValue(object):
    """
    A field value together with the BinXML type it came from.

    Attributes:
      kind (str): one of:
        - ``"int"``: a signed or unsigned integer variant,
        - ``"str"``: a STRING or WSTRING variant,
        - ``"null"``: a NULL variant (an explicit null substitution),
        - ``"other"``: any other variant (boolean, float, binary, GUID,
          filetime, SID, hex integers, nested BinXML, arrays, ...).
      value: the Python value for ``int``/``str`` kinds (an int or str),
        ``None`` for ``null``, and the originating variant node for
        ``other`` so callers can inspect it further.
      type_id (int): the raw BinXML NODE_TYPES identifier.
    """

    __slots__ = ("kind", "value", "type_id")

    def __init__(self, kind, value, type_id):
        self.kind = kind
        self.value = value
        self.type_id = type_id

    def __repr__(self):
        return "TypedValue(kind={!r}, value={!r}, type_id={:#x})".format(self.kind, self.value, self.type_id)

    def __eq__(self, other):
        if not isinstance(other, TypedValue):
            return NotImplemented
        return self.kind == other.kind and self.type_id == other.type_id and self.value == other.value

    def __hash__(self):
        return hash((self.kind, self.type_id, self.value))


def typed_value_from_node(node):
    """
    Wrap a substitution variant node in a TypedValue without rendering
    it to text.  NULL is an explicit value, integers and strings keep
    their native Python types, and everything else is exposed as kind
    ``"other"`` carrying the node itself.
    """
    if isinstance(node, e_nodes.NullTypeNode):
        return TypedValue("null", None, e_nodes.NODE_TYPES.NULL)
    if isinstance(node, INTEGER_TYPE_CLASSES):
        # every integer variant exposes its numeric value through one of
        # byte()/word()/dword()/qword()/num(); string() would also work
        # but would discard the integer type.
        if isinstance(
            node,
            (e_nodes.SignedByteTypeNode, e_nodes.UnsignedByteTypeNode),
        ):
            raw = node.byte()
        elif isinstance(
            node,
            (e_nodes.SignedWordTypeNode, e_nodes.UnsignedWordTypeNode),
        ):
            raw = node.word()
        elif isinstance(
            node,
            (e_nodes.SignedDwordTypeNode, e_nodes.UnsignedDwordTypeNode),
        ):
            raw = node.dword()
        elif isinstance(
            node,
            (e_nodes.SignedQwordTypeNode, e_nodes.UnsignedQwordTypeNode),
        ):
            raw = node.qword()
        else:  # pragma: no cover - exhausted by the tuple above
            raw = int(node.string())
        return TypedValue("int", raw, type_id_of(node))
    if isinstance(node, STRING_TYPE_CLASSES):
        return TypedValue("str", node.string(), type_id_of(node))
    return TypedValue("other", node, type_id_of(node))


# ---------------------------------------------------------------------------
# field extraction
# ---------------------------------------------------------------------------

# locators describe where a value comes from without holding the value
# itself, so they can be cached per template and shared across records:
#   ("sub", index)        -> RootNode.substitutions()[index]
#   ("const", value_node) -> the inline constant carried by the template
#   ("attr", attribute_node, name?) -> an element's attribute value


class EventFields(object):
    """
    The selectable fields of one record.

    System direct children map to a list of TypedValue (virtually always
    one element); EventData Data names map to the list of values carried
    by every Data element sharing that Name, so repeated names are never
    collapsed.  Lookup is by the public field reference
    (``System.EventID`` or ``EventData.SubjectUserName``).
    """

    __slots__ = ("system", "event_data")

    def __init__(self, system=None, event_data=None):
        self.system = system if system is not None else {}
        self.event_data = event_data if event_data is not None else {}

    def get(self, field_ref):
        """
        @return list[TypedValue] for the field, or an empty list when the
          field is absent (distinct from present-but-null).
        """
        section, _, name = field_ref.partition(".")
        if section == "System":
            return self.system.get(name, [])
        if section == "EventData":
            return self.event_data.get(name, [])
        return []

    def names(self):
        for name in self.system:
            yield "System." + name
        for name in self.event_data:
            yield "EventData." + name


def _resolve_locator(locator, substitutions):
    kind = locator[0]
    if kind == "sub":
        return typed_value_from_node(substitutions[locator[1]])
    if kind == "const":
        return typed_value_from_node(locator[1])
    if kind == "attr":
        node = locator[1]
        value_node = node.attribute_value()
        return _value_of_leaf(value_node, substitutions)
    raise ParseException("unknown field locator: {!r}".format(locator))  # pragma: no cover


def _value_of_leaf(node, substitutions):
    """
    Resolve a template leaf (an inline ValueNode or a substitution
    token) to a TypedValue using the given per-record substitution list.
    """
    if isinstance(node, e_nodes.NormalSubstitutionNode) or isinstance(node, e_nodes.ConditionalSubstitutionNode):
        return typed_value_from_node(substitutions[node.index()])
    if isinstance(node, e_nodes.ValueNode):
        return typed_value_from_node(node.children()[0])
    if isinstance(node, e_nodes.AttributeNode):
        return _value_of_leaf(node.attribute_value(), substitutions)
    raise ParseException("unexpected value carrier: {!r}".format(node))  # pragma: no cover


def _schema_cache(chunk):
    """
    Per-chunk cache of field schemas.  It holds only structural locators
    (substitution indices and inline constant nodes), never per-record
    substitution values, so sharing it between records cannot leak one
    record's values into another.  The cache dies with the ChunkHeader
    instance.
    """
    cache = getattr(chunk, "_evtx_query_schemas", None)
    if cache is None:
        cache = chunk._evtx_query_schemas = {}
    return cache


def _build_template_schema(template_node):
    """
    Walk a template's BinXML tree once and describe where each
    selectable field's value comes from.

    EventData is commonly carried by a nested BXML substitution
    (a BXmlTypeNode whose own RootNode has its own template and its own
    substitution indices), so the schema records where such fragments
    occur; extraction later resolves each fragment against its own
    substitution scope.

    @return (system_schema, event_data_schema, bxml_fragments):
      system_schema: dict[element name -> list[locator]]
      event_data_schema: dict[Data Name -> list[locator]] (locators are
        relative to the fragment that declares them)
      bxml_fragments: list of substitution indices of BXmlTypeNode
        substitutions that appear in this template's tree
    """
    system_schema = {}
    event_data_schema = {}
    bxml_fragments = []

    # element stack entries are (tag name, in_system, in_event_data)
    stack = [("", False, False)]

    def rec(node):
        if isinstance(node, e_nodes.OpenStartElementNode):
            tag = node.tag_name()
            _, parent_in_system, parent_in_event_data = stack[-1]
            in_system = tag == "System" or parent_in_system
            in_event_data = tag == "EventData" or parent_in_event_data
            stack.append((tag, in_system, in_event_data))

            if in_system and parent_in_system:
                # direct child element of System: gather its value
                # carriers (element text), ignoring attributes.
                locators = []
                for child in node.children():
                    if isinstance(
                        child,
                        (e_nodes.NormalSubstitutionNode, e_nodes.ConditionalSubstitutionNode),
                    ):
                        locators.append(("sub", child.index()))
                    elif isinstance(child, e_nodes.ValueNode):
                        locators.append(("const", child.children()[0]))
                if locators:
                    system_schema.setdefault(tag, []).extend(locators)

            if in_event_data and tag == "Data":
                name_locator = None
                content_locators = []
                for child in node.children():
                    if isinstance(child, e_nodes.AttributeNode):
                        if child.attribute_name().string() == "Name":
                            name_locator = ("attr", child)
                    elif isinstance(
                        child,
                        (e_nodes.NormalSubstitutionNode, e_nodes.ConditionalSubstitutionNode),
                    ):
                        content_locators.append(("sub", child.index()))
                    elif isinstance(child, e_nodes.ValueNode):
                        content_locators.append(("const", child.children()[0]))
                if name_locator is not None:
                    event_data_schema.setdefault("__data__", []).append((name_locator, content_locators))

            for child in node.children():
                rec(child)
            stack.pop()
        elif isinstance(node, (e_nodes.NormalSubstitutionNode, e_nodes.ConditionalSubstitutionNode)):
            # remember substitution positions that carry a nested BinXML
            # fragment; the node type is confirmed against the actual
            # substitution value during extraction.
            bxml_fragments.append(node.index())
        elif isinstance(node, e_nodes.TemplateInstanceNode):
            # the template instance itself is resolved via the chunk's
            # template table (the node we are already walking); nothing
            # more to do here.
            return
        else:
            if hasattr(node, "children"):
                for child in node.children():
                    rec(child)

    for child in template_node.children():
        rec(child)
    return system_schema, event_data_schema, bxml_fragments


def _root_schema(root_node):
    """
    Get (or build and cache) the field schema of the template referenced
    by the given BinXML root node.  Works for both record roots and
    nested BXmlTypeNode roots.
    """
    instance = root_node.template_instance()
    chunk = root_node._chunk
    key = instance.template_offset()
    cache = _schema_cache(chunk)
    schema = cache.get(key)
    if schema is None:
        template = root_node.template()
        schema = _build_template_schema(template)
        cache[key] = schema
    return schema


def _apply_event_data_schema(event_data, data_schema, substitutions):
    for name_locator, content_locators in data_schema.get("__data__", []):
        name_value = _resolve_locator(name_locator, substitutions)
        # the Name attribute is always a string in well-formed events.
        if name_value.kind != "str":
            continue
        data_name = name_value.value
        values = [_resolve_locator(loc, substitutions) for loc in content_locators]
        if values:
            # repeated Data names accumulate instead of overwriting.
            event_data.setdefault(data_name, []).extend(values)


def _collect_fields(root_node, substitutions, system, event_data, seen_fragments):
    """
    resolve one BinXML scope (a record root or a nested BXML fragment
    root) into the shared System/EventData field dictionaries, then
    recurse into nested BXML fragments using each fragment's own
    substitution list.
    """
    system_schema, data_schema, fragment_indices = _root_schema(root_node)

    for name, locators in system_schema.items():
        values = [_resolve_locator(loc, substitutions) for loc in locators]
        if values:
            system.setdefault(name, []).extend(values)

    _apply_event_data_schema(event_data, data_schema, substitutions)

    for index in fragment_indices:
        if index >= len(substitutions):
            continue
        sub = substitutions[index]
        if not isinstance(sub, e_nodes.BXmlTypeNode):
            continue
        inner_root = sub.root()
        # a fragment can theoretically be referenced more than once;
        # resolve each occurrence, but never recurse into the same root
        # object twice.
        marker = id(inner_root)
        if marker in seen_fragments:
            continue
        seen_fragments.add(marker)
        _collect_fields(inner_root, inner_root.substitutions(), system, event_data, seen_fragments)


def extract_event_fields(record):
    """
    Extract the selectable fields of a record directly from its BinXML.

    No XML is rendered.  Template structural schemas are built once and
    cached on the chunk; per-record work is substitution resolution,
    including descent into nested BXML substitution fragments (which
    carry their own substitution scopes).

    @type record: Evtx.Record
    @rtype EventFields
    """
    root = record.root()
    system = {}
    event_data = {}
    _collect_fields(root, root.substitutions(), system, event_data, set())
    return EventFields(system=system, event_data=event_data)


# ---------------------------------------------------------------------------
# query expression language
# ---------------------------------------------------------------------------
#
# Grammar (case-insensitive keywords):
#
#   expr    := or_expr
#   or_expr := and_expr (OR and_expr)*
#   and_expr:= not_expr (AND not_expr)*
#   not_expr:= NOT not_expr | primary
#   primary := "(" expr ")" | comparison | existence
#   existence: field
#   comparison: field OP value
#   OP      := "=" | "!=" | "<" | "<=" | ">" | ">="
#   value   := integer | "quoted string"
#   field   := Section.Name   (Section is System or EventData)
#
# Semantics:
#   - an existence expression is true when the field occurs at least
#     once; an explicit NULL value still counts as present;
#   - comparisons are evaluated against each of the field's values and
#     are true when ANY value satisfies them; a missing field makes
#     every single-item comparison false (NOT then negates that);
#   - string literals compare only against str-kind values, integer
#     literals only against int-kind values; incompatible kinds (and
#     NULL / "other") make the individual comparison false rather than
#     coercing anything;
#   - ordering operators (<, <=, >, >=) require integer operands.


class QuerySyntaxError(ValueError):
    """raised when a query expression cannot be parsed."""


class _Tokenizer(object):
    _KEYWORDS = {"AND", "OR", "NOT"}

    def __init__(self, text):
        self.tokens = []
        i = 0
        n = len(text)
        while i < n:
            c = text[i]
            if c.isspace():
                i += 1
                continue
            if c == "(":
                self.tokens.append(("LPAREN", "("))
                i += 1
                continue
            if c == ")":
                self.tokens.append(("RPAREN", ")"))
                i += 1
                continue
            if c in "=<>!":
                if c == "!" and i + 1 < n and text[i + 1] == "=":
                    self.tokens.append(("OP", "!="))
                    i += 2
                    continue
                if c in "<>" and i + 1 < n and text[i + 1] == "=":
                    self.tokens.append(("OP", c + "="))
                    i += 2
                    continue
                if c in "=<>":
                    self.tokens.append(("OP", c))
                    i += 1
                    continue
                raise QuerySyntaxError("unexpected '!' at position {}".format(i))
            if c == '"' or c == "'":
                quote = c
                j = i + 1
                buf = []
                while j < n and text[j] != quote:
                    if text[j] == "\\" and j + 1 < n:
                        buf.append(text[j + 1])
                        j += 2
                    else:
                        buf.append(text[j])
                        j += 1
                if j >= n:
                    raise QuerySyntaxError("unterminated string literal")
                self.tokens.append(("STRING", "".join(buf)))
                i = j + 1
                continue
            # bare word: field reference, keyword, integer literal
            # (including a leading minus sign), or 0x hexadecimal.
            j = i
            while j < n and not text[j].isspace() and text[j] not in "()=<>!\"'":
                j += 1
            word = text[i:j]
            upper = word.upper()
            if upper in self._KEYWORDS:
                self.tokens.append((upper, upper))
            else:
                self.tokens.append(("WORD", word))
            i = j
        self.tokens.append(("EOF", None))
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos]

    def next(self):
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok


class _Node(object):
    def evaluate(self, fields):  # pragma: no cover - interface
        raise NotImplementedError


class _Or(_Node):
    def __init__(self, left, right):
        self.left = left
        self.right = right

    def evaluate(self, fields):
        return self.left.evaluate(fields) or self.right.evaluate(fields)


class _And(_Node):
    def __init__(self, left, right):
        self.left = left
        self.right = right

    def evaluate(self, fields):
        return self.left.evaluate(fields) and self.right.evaluate(fields)


class _Not(_Node):
    def __init__(self, operand):
        self.operand = operand

    def evaluate(self, fields):
        return not self.operand.evaluate(fields)


class _Existence(_Node):
    def __init__(self, field_ref):
        self.field_ref = field_ref

    def evaluate(self, fields):
        return len(fields.get(self.field_ref)) > 0


class _Comparison(_Node):
    _OPS = ("=", "!=", "<", "<=", ">", ">=")

    def __init__(self, field_ref, op, literal_kind, literal_value):
        if op not in self._OPS:
            raise QuerySyntaxError("unsupported operator: {!r}".format(op))
        if op in ("<", "<=", ">", ">=") and literal_kind != "int":
            raise QuerySyntaxError("operator {!r} requires an integer literal".format(op))
        self.field_ref = field_ref
        self.op = op
        self.literal_kind = literal_kind
        self.literal_value = literal_value

    def evaluate(self, fields):
        values = fields.get(self.field_ref)
        for typed in values:
            if self._match(typed):
                return True
        # missing field, or no value of a compatible kind: false.
        return False

    def _match(self, typed):
        if typed.kind == "null" or typed.kind == "other":
            return False
        if typed.kind != self.literal_kind:
            # no string<->integer coercion: incompatible comparison is false.
            return False
        if self.op == "=":
            return typed.value == self.literal_value
        if self.op == "!=":
            return typed.value != self.literal_value
        if self.op == "<":
            return typed.value < self.literal_value
        if self.op == "<=":
            return typed.value <= self.literal_value
        if self.op == ">":
            return typed.value > self.literal_value
        if self.op == ">=":
            return typed.value >= self.literal_value
        return False  # pragma: no cover


class _Parser(object):
    def __init__(self, text):
        self.tokens = _Tokenizer(text)

    def parse(self):
        node = self._parse_or()
        if self.tokens.peek()[0] != "EOF":
            raise QuerySyntaxError("unexpected token: {!r}".format(self.tokens.peek()[1]))
        return node

    def _parse_or(self):
        node = self._parse_and()
        while self.tokens.peek()[0] == "OR":
            self.tokens.next()
            node = _Or(node, self._parse_and())
        return node

    def _parse_and(self):
        node = self._parse_not()
        while self.tokens.peek()[0] == "AND":
            self.tokens.next()
            node = _And(node, self._parse_not())
        return node

    def _parse_not(self):
        if self.tokens.peek()[0] == "NOT":
            self.tokens.next()
            return _Not(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self):
        kind, value = self.tokens.peek()
        if kind == "LPAREN":
            self.tokens.next()
            node = self._parse_or()
            if self.tokens.peek()[0] != "RPAREN":
                raise QuerySyntaxError("missing closing parenthesis")
            self.tokens.next()
            return node
        if kind == "WORD":
            return self._parse_field_expr()
        raise QuerySyntaxError("expected a field reference or '('")

    def _parse_field_expr(self):
        _, field_ref = self.tokens.next()
        section, dot, _ = field_ref.partition(".")
        if not dot or section not in ("System", "EventData"):
            raise QuerySyntaxError(
                "field references must look like System.Name or EventData.Name, got {!r}".format(field_ref)
            )
        if self.tokens.peek()[0] != "OP":
            # bare field: existence test
            return _Existence(field_ref)
        _, op = self.tokens.next()
        lit_kind, lit_value = self.tokens.next()
        if lit_kind == "STRING":
            return _Comparison(field_ref, op, "str", lit_value)
        if lit_kind == "WORD":
            try:
                integer = parse_integer_literal(lit_value)
            except ValueError:
                raise QuerySyntaxError("expected a quoted string or integer literal, got {!r}".format(lit_value))
            return _Comparison(field_ref, op, "int", integer)
        raise QuerySyntaxError("expected a comparison value after {!r}".format(op))


def parse_integer_literal(word):
    """
    Parse an integer query literal: decimal, or 0x-prefixed hexadecimal.
    A leading '-' is accepted for negative decimal values.
    """
    if word.lower().startswith("0x"):
        return int(word, 16)
    return int(word, 10)


def parse_query(text):
    """
    Parse a query expression string into an evaluable query object.

    The object exposes ``matches(record_or_fields)`` and
    ``evaluate(fields)``.

    @raises QuerySyntaxError
    """
    if text is None or not str(text).strip():
        raise QuerySyntaxError("empty query expression")
    root = _Parser(str(text)).parse()
    return Query(root)


class Query(object):
    """
    A parsed BinXML query.  Build one with `parse_query`; evaluate it
    against an `Evtx.Record` (fields are extracted on the fly) or a
    pre-extracted `EventFields` instance.
    """

    def __init__(self, root_node):
        self._root = root_node

    def evaluate(self, fields):
        return self._root.evaluate(fields)

    def matches(self, record_or_fields):
        if isinstance(record_or_fields, EventFields):
            fields = record_or_fields
        else:
            fields = extract_event_fields(record_or_fields)
        return self.evaluate(fields)


# ---------------------------------------------------------------------------
# record iteration helpers
# ---------------------------------------------------------------------------


def filter_records(records, query):
    """
    Yield the records matched by the query.  Non-matching records are
    consumed but never rendered to XML: field extraction works directly
    on the BinXML structures.

    The walk is streaming and keeps the Python heap bounded: consumed
    records (whose BinXML nodes form reference cycles) are reclaimed with
    a periodic cyclic garbage collection, so nothing accumulates with the
    number of records even when the caller discards every result.

    @type records: iterable of Evtx.Record
    @type query: Query or str
    """
    if isinstance(query, str):
        query = parse_query(query)
    consumed = 0
    for record in records:
        if query.matches(record):
            yield record
        consumed += 1
        if consumed % GC_EVERY_RECORDS == 0:
            gc.collect()
