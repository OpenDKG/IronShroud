// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Platform.Storage;

namespace LockTier.UI.Avalonia.Views;

public partial class SecurityView : UserControl
{
    public SecurityView()
    {
        InitializeComponent();

        if (this.FindControl<Border>("FileDropZone") is { } dropZone)
        {
            dropZone.AddHandler(DragDrop.DragOverEvent, OnFileDragOver);
            dropZone.AddHandler(DragDrop.DragLeaveEvent, OnFileDragLeave);
            dropZone.AddHandler(DragDrop.DropEvent, OnFileDropAsync);
        }
    }

    private void OnFileDragOver(object? sender, DragEventArgs e)
    {
        var hasFiles = e.DataTransfer.Contains(DataFormat.File);
        e.DragEffects = hasFiles ? DragDropEffects.Copy : DragDropEffects.None;
        if (sender is Border border)
        {
            border.Classes.Set("drag-over", hasFiles);
        }

        e.Handled = true;
    }

    private void OnFileDragLeave(object? sender, DragEventArgs e)
    {
        if (sender is Border border)
        {
            border.Classes.Remove("drag-over");
        }
    }

    private async void OnFileDropAsync(object? sender, DragEventArgs e)
    {
        if (sender is Border border)
        {
            border.Classes.Remove("drag-over");
        }

        var items = e.DataTransfer.TryGetFiles();
        if (items is null)
        {
            return;
        }

        var paths = items
            .Select(item => item.TryGetLocalPath())
            .Where(path => !string.IsNullOrWhiteSpace(path))
            .Select(path => path!)
            .ToArray();
        if (paths.Length == 0)
        {
            return;
        }

        e.Handled = true;
        if (DataContext is SecurityPageViewModel vm)
        {
            await vm.ScanDroppedPathsAsync(paths).ConfigureAwait(true);
        }
    }
}
