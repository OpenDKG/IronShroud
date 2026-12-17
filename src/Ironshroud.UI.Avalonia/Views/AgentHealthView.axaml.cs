// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;

namespace Ironshroud.UI.Avalonia.Views;

public partial class AgentHealthView : UserControl
{
    public AgentHealthView()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);

        // Always start the health page pinned at the top when it is (re)shown.
        if (PageScroll is null)
        {
            return;
        }

        PageScroll.Offset = default;
        Dispatcher.UIThread.Post(() =>
        {
            if (PageScroll is not null)
            {
                PageScroll.Offset = default;
            }
        }, DispatcherPriority.Loaded);
    }
}
