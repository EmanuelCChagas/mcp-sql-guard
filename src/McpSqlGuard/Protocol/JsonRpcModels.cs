using System.Text.Json;
using System.Text.Json.Serialization;

namespace McpSqlGuard.Protocol;

public static class JsonRpcErrorCodes
{
    public const int ParseError = -32700;
    public const int InvalidRequest = -32600;
    public const int MethodNotFound = -32601;
    public const int InvalidParams = -32602;
    public const int InternalError = -32603;
}

public sealed record JsonRpcError(
    [property: JsonPropertyName("code")] int Code,
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("data")] object? Data = null);

public sealed record JsonRpcResponse(
    [property: JsonPropertyName("jsonrpc")] string JsonRpc,
    [property: JsonPropertyName("id")] JsonElement? Id,
    [property: JsonPropertyName("result")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    object? Result = null,
    [property: JsonPropertyName("error")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    JsonRpcError? Error = null)
{
    public static JsonRpcResponse Success(JsonElement? id, object result) =>
        new("2.0", id, Result: result, Error: null);

    public static JsonRpcResponse Failure(JsonElement? id, int code, string message, object? data = null) =>
        new("2.0", id, Result: null, Error: new JsonRpcError(code, message, data));
}
