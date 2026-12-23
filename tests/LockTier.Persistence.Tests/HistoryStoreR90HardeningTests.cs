// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using LockTier.Contracts.History;
using LockTier.Persistence;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LockTier.Persistence.Tests;

public sealed class HistoryStoreR90HardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r90-history-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private static async Task<string> CreateValidDatabaseAsync(string directory)
    {
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "locktier.db");
        var store = new HistoryStore(path);
        await store.InitializeAsync(CancellationToken.None);
        await store.RecordThroughputAsync(DateTimeOffset.UtcNow, 10, 20, 30);
        await using (var connection = new SqliteConnection($"Data Source={path}"))
        {
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
            await command.ExecuteNonQueryAsync();
        }

        store.Dispose();
        SqliteConnection.ClearAllPools();
        return path;
    }

    [Theory]
    [InlineData("truncate-512")]
    [InlineData("truncate-4096")]
    [InlineData("corrupt-header-page")]
    public async Task Initialize_recovers_from_truncated_or_page_corrupt_sqlite_databases(string scenario)
    {
        var dir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, scenario)).FullName;
        var path = await CreateValidDatabaseAsync(dir);
        switch (scenario)
        {
            case "truncate-512":
                await using (var fs = new FileStream(path, FileMode.Open, FileAccess.ReadWrite))
                {
                    fs.SetLength(512);
                }
                break;
            case "truncate-4096":
                await using (var fs = new FileStream(path, FileMode.Open, FileAccess.ReadWrite))
                {
                    if (fs.Length > 4096)
                    {
                        fs.SetLength(4096);
                    }
                }
                break;
            case "corrupt-header-page":
                var bytes = await File.ReadAllBytesAsync(path);
                for (var i = 100; i < 200 && i < bytes.Length; i++)
                {
                    bytes[i] = 0xFF;
                }
                await File.WriteAllBytesAsync(path, bytes);
                break;
        }

        var store = new HistoryStore(path);
        await store.InitializeAsync(CancellationToken.None);
        var page = await store.QueryAsync(new HistoryQuery
        {
            FromUtc = DateTimeOffset.UtcNow.AddMinutes(-5),
            ToUtc = DateTimeOffset.UtcNow.AddMinutes(5),
        });

        Assert.Equal(0, page.TotalCount);
        Assert.NotEmpty(Directory.GetFiles(dir, "locktier.db.corrupt-*"));
    }

    [Fact]
    public async Task Corrupt_recovery_keeps_distinct_forensic_backups_for_repeated_recoveries()
    {
        var dir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "collision")).FullName;
        var path = Path.Combine(dir, "locktier.db");
        for (var i = 0; i < 2; i++)
        {
            await File.WriteAllTextAsync(path, "corrupt-" + i.ToString(System.Globalization.CultureInfo.InvariantCulture), Encoding.UTF8);
            using var store = new HistoryStore(path);
            await store.InitializeAsync(CancellationToken.None);
            SqliteConnection.ClearAllPools();
        }

        var backups = Directory.GetFiles(dir, "locktier.db.corrupt-*");
        Assert.Equal(2, backups.Length);
        Assert.Contains(backups, backup => File.ReadAllText(backup) == "corrupt-0");
        Assert.Contains(backups, backup => File.ReadAllText(backup) == "corrupt-1");
    }
}
