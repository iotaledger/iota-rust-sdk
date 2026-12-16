// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

using IotaSdk;

class PrintLogger : Logger
{
    static string FormatFields(Dictionary<string, string> fields)
    {
        return string.Join(" ", fields.OrderBy(field => field.Key, StringComparer.Ordinal)
            .Select(field => $"{field.Key}={field.Value}"));
    }

    public void Log(LogEvent @event)
    {
        var spans = string.Join(" ", @event.Spans.Select(span => $"{span.Name}{{{FormatFields(span.Fields)}}}"));
        Console.WriteLine($"{@event.Level.ToString().ToUpper()} {@event.Target}: {@event.Message} {FormatFields(@event.Fields)} {spans}");
    }
}

class Program
{
    static async Task Main(string[] args)
    {
        Iota.SetLogger(new PrintLogger(), LogLevel.Debug);

        var client = GraphQlClient.NewTestnet();

        try
        {
            var chainId = await client.ChainId();
            Console.WriteLine($"Chain ID: {chainId}");
        }
        catch (SdkFfiException ex)
        {
            Console.Error.WriteLine($"Failed to get chain ID: {ex.Message}");
            Environment.Exit(1);
        }
    }
}
