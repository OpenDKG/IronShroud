// SPDX-License-Identifier: GPL-3.0-or-later
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace LockTier.Presentation;

/// <summary>Portable base for every navigation destination.</summary>
public abstract class PageViewModel : ObservableObject
{
    protected PageViewModel(string title, string subtitle, string glyph)
    {
        Title = title;
        Subtitle = subtitle;
        Glyph = glyph;
    }

    public string Title { get; }

    public string Subtitle { get; }

    /// <summary>Portable icon key. Hosts map it to their own icon set.</summary>
    public string Glyph { get; }

    /// <summary>
    /// Optional navigation group shown above this page. Only the first page of a group carries it,
    /// so a host can render headers without inventing a second collection.
    /// </summary>
    public string? GroupLabel
    {
        get => _groupLabel;
        set
        {
            if (SetProperty(ref _groupLabel, value))
            {
                OnPropertyChanged(nameof(HasGroupLabel));
            }
        }
    }

    /// <summary>True when this page starts a navigation group.</summary>
    public bool HasGroupLabel => !string.IsNullOrEmpty(_groupLabel);

    /// <summary>True when the navigation group started by this page is expanded.</summary>
    public bool IsGroupExpanded
    {
        get => _isGroupExpanded;
        set
        {
            if (SetProperty(ref _isGroupExpanded, value))
            {
                OnPropertyChanged(nameof(GroupChevron));
            }
        }
    }

    public string GroupChevron => _isGroupExpanded ? "▾" : "▸";

    /// <summary>Controls whether this item's nav row is visible (hidden when its group is collapsed).</summary>
    public bool IsNavItemVisible
    {
        get => _isNavItemVisible;
        set => SetProperty(ref _isNavItemVisible, value);
    }

    public bool IsNotificationsEnabled => NotificationSettingsStore.Enabled;

    public bool IsNotificationsDisabled => !NotificationSettingsStore.Enabled;

    public IRelayCommand SetNotificationsOnCommand => _setNotificationsOnCommand ??= new RelayCommand(() =>
    {
        NotificationSettingsStore.SetEnabled(true);
        NotifyNotificationStateChanged();
    });

    public IRelayCommand SetNotificationsOffCommand => _setNotificationsOffCommand ??= new RelayCommand(() =>
    {
        NotificationSettingsStore.SetEnabled(false);
        NotifyNotificationStateChanged();
    });

    public void NotifyNotificationStateChanged()
    {
        OnPropertyChanged(nameof(IsNotificationsEnabled));
        OnPropertyChanged(nameof(IsNotificationsDisabled));
    }

    private string? _groupLabel;
    private bool _isGroupExpanded = true;
    private bool _isNavItemVisible = true;
    private RelayCommand? _setNotificationsOnCommand;
    private RelayCommand? _setNotificationsOffCommand;
}
