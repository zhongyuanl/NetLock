using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

namespace NetLockWin.App.Views;

public partial class WatchdogAlertWindow : Window
{
    private readonly Action _onPrimary;
    private readonly Action? _onSecondary;

    public WatchdogAlertWindow(
        string title,
        string body,
        string primaryLabel,
        string secondaryLabel,
        bool isDark,
        Action onPrimary,
        Action? onSecondary = null)
    {
        _onPrimary = onPrimary;
        _onSecondary = onSecondary;
        InitializeComponent();

        TitleText.Text = title;
        BodyText.Text = body;
        PrimaryBtnText.Text = primaryLabel;
        SecondaryBtnText.Text = secondaryLabel;

        if (isDark)
        {
            CardBorder.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(32, 36, 46));
            CardBorder.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromArgb(46, 255, 255, 255));
            TitleText.Foreground = System.Windows.Media.Brushes.White;
            BodyText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromArgb(204, 255, 255, 255));
            SecondaryBtn.Background = new SolidColorBrush(System.Windows.Media.Color.FromArgb(30, 255, 255, 255));
            SecondaryBtn.Foreground = System.Windows.Media.Brushes.White;
        }
    }

    private void OnPrimaryClick(object sender, RoutedEventArgs e)
    {
        Close();
        _onPrimary();
    }

    private void OnSecondaryClick(object sender, RoutedEventArgs e)
    {
        Close();
        _onSecondary?.Invoke();
    }
}
