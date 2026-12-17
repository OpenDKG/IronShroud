// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Specialized;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace Ironshroud.UI.Avalonia.Views;

public partial class AgentStatsView : UserControl
{
    private ScrollViewer? _activityInnerScroll;
    private INotifyCollectionChanged? _activityCollection;
    private bool _attached;

    public AgentStatsView() => InitializeComponent();

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _attached = true;

        if (PageScroll is not null)
        {
            PageScroll.Offset = default;
        }

        Dispatcher.UIThread.Post(() =>
        {
            if (!_attached)
            {
                return;
            }

            if (PageScroll is not null)
            {
                PageScroll.Offset = default;
            }

            _activityInnerScroll = ActivityList?
                .GetVisualDescendants()
                .OfType<ScrollViewer>()
                .FirstOrDefault();

            if (_activityInnerScroll is not null)
            {
                _activityInnerScroll.Offset = default;
            }

            SubscribeActivity();
        }, DispatcherPriority.Loaded);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _attached = false;
        UnsubscribeActivity();
        _activityInnerScroll = null;
        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_attached)
        {
            SubscribeActivity();
        }
    }

    private void SubscribeActivity()
    {
        if (!_attached)
        {
            return;
        }

        var collection = (DataContext as AgentsPageViewModel)?.Activity as INotifyCollectionChanged;
        if (ReferenceEquals(collection, _activityCollection))
        {
            return;
        }

        UnsubscribeActivity();
        _activityCollection = collection;
        if (_activityCollection is not null)
        {
            _activityCollection.CollectionChanged += OnActivityCollectionChanged;
        }
    }

    private void UnsubscribeActivity()
    {
        if (_activityCollection is not null)
        {
            _activityCollection.CollectionChanged -= OnActivityCollectionChanged;
            _activityCollection = null;
        }
    }

    private void OnActivityCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (_attached && _activityInnerScroll is not null && _activityInnerScroll.Offset.Y <= 8)
            {
                _activityInnerScroll.Offset = default;
            }
        }, DispatcherPriority.Loaded);
    }
}
