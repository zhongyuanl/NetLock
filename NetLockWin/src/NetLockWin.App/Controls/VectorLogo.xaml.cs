using System.Windows;
using System.Windows.Media;

namespace NetLockWin.App.Controls;

public partial class VectorLogo : System.Windows.Controls.UserControl
{
    public static readonly DependencyProperty IsAlertProperty =
        DependencyProperty.Register(nameof(IsAlert), typeof(bool), typeof(VectorLogo),
            new PropertyMetadata(false, OnVisualPropsChanged));

    public static readonly DependencyProperty CompactBadgeProperty =
        DependencyProperty.Register(nameof(CompactBadge), typeof(bool), typeof(VectorLogo),
            new PropertyMetadata(false, OnVisualPropsChanged));

    public bool IsAlert
    {
        get => (bool)GetValue(IsAlertProperty);
        set => SetValue(IsAlertProperty, value);
    }

    public bool CompactBadge
    {
        get => (bool)GetValue(CompactBadgeProperty);
        set => SetValue(CompactBadgeProperty, value);
    }

    public VectorLogo()
    {
        InitializeComponent();
        UpdateColors();
    }

    private static void OnVisualPropsChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is VectorLogo logo) logo.UpdateColors();
    }

    private void UpdateColors()
    {
        if (CompactBadge)
        {
            SquircleRect.Visibility = Visibility.Collapsed;
            var lockColor = IsAlert
                ? System.Windows.Media.Color.FromRgb(255, 59, 48)
                : System.Windows.Media.Color.FromRgb(0, 122, 255);
            var lockBrush = new SolidColorBrush(lockColor);
            ShacklePath.Stroke = lockBrush;
            BodyRect.Fill = lockBrush;

            var innerBrush = System.Windows.Media.Brushes.White;
            Arc1.Stroke = innerBrush;
            Arc2.Stroke = innerBrush;
            WifiDot.Fill = innerBrush;
        }
        else
        {
            SquircleRect.Visibility = Visibility.Visible;
            GradStart.Color = IsAlert
                ? System.Windows.Media.Color.FromRgb(255, 77, 64)
                : System.Windows.Media.Color.FromRgb(34, 145, 255);
            GradEnd.Color = IsAlert
                ? System.Windows.Media.Color.FromRgb(214, 31, 26)
                : System.Windows.Media.Color.FromRgb(0, 80, 208);

            ShacklePath.Stroke = System.Windows.Media.Brushes.White;
            BodyRect.Fill = System.Windows.Media.Brushes.White;

            var signalColor = IsAlert
                ? System.Windows.Media.Color.FromRgb(234, 46, 41)
                : System.Windows.Media.Color.FromRgb(16, 185, 129);
            var signalBrush = new SolidColorBrush(signalColor);
            Arc1.Stroke = signalBrush;
            Arc2.Stroke = signalBrush;
            WifiDot.Fill = signalBrush;
        }
    }
}
