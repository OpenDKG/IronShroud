// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;

namespace Ironshroud.UI.Avalonia.Views;

public partial class AiAnalystView : UserControl
{
    private INotifyPropertyChanged? _viewModel;
    private bool _attached;

    public AiAnalystView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) => AttachViewModel();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _attached = true;
        AttachViewModel();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _attached = false;
        DetachViewModel();
        base.OnDetachedFromVisualTree(e);
    }

    private void AttachViewModel()
    {
        DetachViewModel();
        if (!_attached)
        {
            return;
        }

        _viewModel = DataContext as INotifyPropertyChanged;
        if (_viewModel is not null)
        {
            _viewModel.PropertyChanged += OnViewModelPropertyChanged;
        }
    }

    private void DetachViewModel()
    {
        if (_viewModel is not null)
        {
            _viewModel.PropertyChanged -= OnViewModelPropertyChanged;
            _viewModel = null;
        }
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!string.Equals(e.PropertyName, nameof(AiAnalystPageViewModel.SelectedFinding), StringComparison.Ordinal))
        {
            return;
        }

        Dispatcher.UIThread.Post(() =>
        {
            if (!_attached)
            {
                return;
            }

            if (ResultScroll is not null)
            {
                ResultScroll.Offset = default;
            }

            if ((DataContext as AiAnalystPageViewModel)?.SelectedFinding is null ||
                PageScroll is null ||
                ResultsGrid is null ||
                PageScroll.Viewport.Height <= 0)
            {
                return;
            }

            var topLeft = ResultsGrid.TranslatePoint(default, PageScroll);
            if (topLeft is not { } origin)
            {
                return;
            }

            var resultsBottomInViewport = origin.Y + ResultsGrid.Bounds.Height;
            if (resultsBottomInViewport > PageScroll.Viewport.Height)
            {
                var maxOffset = Math.Max(0, PageScroll.Extent.Height - PageScroll.Viewport.Height);
                var targetY = Math.Clamp(
                    PageScroll.Offset.Y + (resultsBottomInViewport - PageScroll.Viewport.Height),
                    0,
                    maxOffset);
                PageScroll.Offset = new Vector(PageScroll.Offset.X, targetY);
            }
        }, DispatcherPriority.Loaded);
    }
}
