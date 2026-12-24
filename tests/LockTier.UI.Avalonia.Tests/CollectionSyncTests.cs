// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using LockTier.UI.Avalonia;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class CollectionSyncTests
{
    [Fact]
    public void SyncInPlace_WithDuplicateItemsInDesired_DoesNotThrowAndPreservesDuplicates()
    {
        var target = new ObservableCollection<string>();
        var desired = new[] { "alpha", "alpha", "beta", "alpha" };

        CollectionSync.SyncInPlace(target, desired);

        Assert.Equal(desired, target);
    }

    [Fact]
    public void SyncInPlace_ReordersAndTrimsExtraDuplicatesCleanly()
    {
        var target = new ObservableCollection<string> { "beta", "alpha", "alpha", "alpha", "gamma" };
        var desired = new[] { "alpha", "beta", "alpha" };

        CollectionSync.SyncInPlace(target, desired);

        Assert.Equal(desired, target);
    }
}
