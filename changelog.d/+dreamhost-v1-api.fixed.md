The `dreamhost` provider uses the DreamHost v1 REST API, because DreamHost
retired the legacy API. Create a new API key with the `dns:read` and
`dns:write` permissions. MX records are not supported, because the API
cannot write them
