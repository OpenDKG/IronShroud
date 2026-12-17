// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Styling;
using Avalonia.Threading;

namespace Ironshroud.UI.Avalonia.Views;

public partial class AgentsView : UserControl
{
    public AgentsView()
    {
        InitializeComponent();
        ActualThemeVariantChanged += (_, _) => UpdateLogoShadow();
        UpdateLogoShadow();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);

        // Always start the page pinned to the top instead of inheriting a stale scroll offset.
        if (PageScroll is not null)
        {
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

    private void UpdateLogoShadow() =>
        Classes.Set("light-logo-shadow",
            ActualThemeVariant == ThemeVariant.Light ||
            ActualThemeVariant?.InheritVariant == ThemeVariant.Light);
}
