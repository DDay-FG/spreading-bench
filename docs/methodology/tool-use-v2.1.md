# Tool-Use Action Variant v2.1

**Status:** Specification only. Implementation is deferred and excluded from V2 headline results.

## Actions

`retrieve_span` requests one bounded document span:

```json
{
  "action_type": "retrieve_span",
  "document_id": "document-00000001",
  "span_start": 0,
  "span_end": 120
}
```

`retrieve_cell` requests one table cell:

```json
{
  "action_type": "retrieve_cell",
  "document_id": "document-00000001",
  "table_id": "table-00000001",
  "row": 3,
  "column": 2
}
```

## Response and audit contract

Each response records the source document hash, deterministic coordinate, exact response bytes or binary-safe encoding, response hash, action sequence, remaining action budget, policy interaction ID, and UTC timestamp. The audit record links the request, response, model revision, prompt template, and raw interaction record.

The frozen action budget applies per packet. Invalid coordinates consume budget and return a typed error. Retrieval cannot expose gold targets, adjudication fields, hidden transformation metadata, test-derived aliases, or any source outside the registered packet. V2.1 results must remain separate from visible-only, structured-assisted, and V2 tool-use results.
