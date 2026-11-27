using System.Collections.Concurrent;
using System.Text;
using Microsoft.Extensions.Logging;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>
/// Collects every log record (category, event, formatted message, structured values, scopes, exception)
/// so security tests can assert that no secret or personal data was logged (ADR-0001 logging rules).
/// </summary>
public sealed class CapturingLoggerProvider : ILoggerProvider, ISupportExternalScope
{
    private readonly ConcurrentQueue<LogRecord> _records = new();
    private IExternalScopeProvider _scopes = new LoggerExternalScopeProvider();

    public IReadOnlyCollection<LogRecord> Records => _records.ToArray();

    public ILogger CreateLogger(string categoryName) => new CapturingLogger(categoryName, this);

    public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _scopes = scopeProvider;

    public void Dispose()
    {
    }

    /// <summary>All captured text in one string, for "must not contain" assertions.</summary>
    public string AllText() => string.Join('\n', _records.Select(r => r.Text));

    public sealed record LogRecord(string Category, EventId EventId, LogLevel Level, string Text);

    private sealed class CapturingLogger(string category, CapturingLoggerProvider owner) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => owner._scopes.Push(state);

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            var text = new StringBuilder();
            text.Append(category).Append(" [").Append(eventId.Id).Append("] ").Append(formatter(state, exception));

            if (state is IEnumerable<KeyValuePair<string, object?>> values)
            {
                foreach (var (key, value) in values)
                {
                    text.Append(" | ").Append(key).Append('=').Append(value);
                }
            }

            owner._scopes.ForEachScope((scope, sb) => sb.Append(" | scope=").Append(scope), text);

            if (exception is not null)
            {
                text.Append(" | exception=").Append(exception);
            }

            owner._records.Enqueue(new LogRecord(category, eventId, logLevel, text.ToString()));
        }
    }
}
