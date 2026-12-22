// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.VisualTree;

namespace LockTier.UI.Avalonia.Controls;

/// <summary>
/// Selectable text for read-only pages. Provides a native right-click Copy / Select All context menu
/// everywhere an ancestor row does not already define its own context menu, and keeps left-click
/// ListBox row selection working smoothly.
/// </summary>
public sealed class LockTierSelectableTextBlock : SelectableTextBlock
{
    public LockTierSelectableTextBlock()
    {
        AttachedToVisualTree += OnAttachedToVisualTree;
    }

    private void OnAttachedToVisualTree(object? sender, VisualTreeAttachmentEventArgs e)
    {
        if (ContextMenu is not null || HasAncestorContextMenu())
        {
            return;
        }

        var copyItem = new MenuItem { Header = "Copy" };
        copyItem.Click += async (_, _) => await CopySelectionOrAllAsync().ConfigureAwait(true);

        var selectAllItem = new MenuItem { Header = "Select All" };
        selectAllItem.Click += (_, _) => SelectAll();

        ContextMenu = new ContextMenu
        {
            Items = { copyItem, selectAllItem },
        };
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            // Let right-click open our Copy/Select All menu (or bubble to an ancestor row's menu)
            // without collapsing the current text selection.
            return;
        }

        DataListSelection.SelectContainingListItem(this);
        base.OnPointerPressed(e);
    }

    private bool HasAncestorContextMenu()
    {
        foreach (var ancestor in this.GetVisualAncestors())
        {
            if (ancestor is Control control && control.ContextMenu is not null)
            {
                return true;
            }
        }

        return false;
    }

    private async Task CopySelectionOrAllAsync()
    {
        var textToCopy = !string.IsNullOrEmpty(SelectedText) ? SelectedText : Text;
        if (string.IsNullOrEmpty(textToCopy))
        {
            return;
        }

        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard is not null)
        {
            await clipboard.SetValueAsync(DataFormat.Text, textToCopy).ConfigureAwait(true);
        }
    }
}
