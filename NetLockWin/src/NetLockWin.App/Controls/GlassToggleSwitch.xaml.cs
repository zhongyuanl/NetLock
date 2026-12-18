using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;

namespace NetLockWin.App.Controls;

/// <summary>
/// Real ToggleButton-backed Apple Green (#15BF6B) capsule switch with mouse capture,
/// keyboard accessibility, and smooth thumb slide animation. Supports standard (38x22) and compact (34x19) sizes.
/// </summary>
public partial class GlassToggleSwitch : System.Windows.Controls.UserControl
{
    public static readonly DependencyProperty IsOnProperty =
        DependencyProperty.Register(nameof(IsOn), typeof(bool), typeof(GlassToggleSwitch),
            new FrameworkPropertyMetadata(false, FrameworkPropertyMetadataOptions.BindsTwoWayByDefault, OnStateChanged));

    public static readonly DependencyProperty IsDarkProperty =
        DependencyProperty.Register(nameof(IsDark), typeof(bool), typeof(GlassToggleSwitch),
            new PropertyMetadata(false, OnStateChanged));

    public static readonly DependencyProperty IsCompactProperty =
        DependencyProperty.Register(nameof(IsCompact), typeof(bool), typeof(GlassToggleSwitch),
            new PropertyMetadata(false, OnSizeChanged));

    public static readonly DependencyProperty ActiveColorProperty =
        DependencyProperty.Register(nameof(ActiveColor), typeof(System.Windows.Media.Color), typeof(GlassToggleSwitch),
            new PropertyMetadata(System.Windows.Media.Color.FromRgb(21, 191, 107), OnStateChanged));

    public event EventHandler<bool>? Toggled;

    private Border? _track;
    private Ellipse? _thumb;
    private TranslateTransform? _thumbTransform;

    public bool IsOn
    {
        get => (bool)GetValue(IsOnProperty);
        set => SetValue(IsOnProperty, value);
    }

    public bool IsDark
    {
        get => (bool)GetValue(IsDarkProperty);
        set => SetValue(IsDarkProperty, value);
    }

    public bool IsCompact
    {
        get => (bool)GetValue(IsCompactProperty);
        set => SetValue(IsCompactProperty, value);
    }

    public System.Windows.Media.Color ActiveColor
    {
        get => (System.Windows.Media.Color)GetValue(ActiveColorProperty);
        set => SetValue(ActiveColorProperty, value);
    }

    public GlassToggleSwitch()
    {
        InitializeComponent();
        RootToggle.Loaded += (_, _) =>
        {
            ResolveTemplateParts();
            ApplyDimensions();
            UpdateVisual(animate: false);
        };
    }

    private void ResolveTemplateParts()
    {
        if (RootToggle.Template is null) return;
        RootToggle.ApplyTemplate();
        _track = RootToggle.Template.FindName("Track", RootToggle) as Border;
        _thumb = RootToggle.Template.FindName("Thumb", RootToggle) as Ellipse;
        _thumbTransform = RootToggle.Template.FindName("ThumbTransform", RootToggle) as TranslateTransform;
    }

    private static void OnStateChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is GlassToggleSwitch sw)
        {
            sw.UpdateVisual(animate: sw.IsLoaded);
        }
    }

    private static void OnSizeChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is GlassToggleSwitch sw)
        {
            sw.ApplyDimensions();
            sw.UpdateVisual(animate: false);
        }
    }

    private void OnToggleButtonClick(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        bool next = RootToggle.IsChecked == true;
        SetCurrentValue(IsOnProperty, next);
        Toggled?.Invoke(this, next);
    }

    private void ApplyDimensions()
    {
        if (_track is null || _thumb is null) return;
        if (IsCompact)
        {
            _track.Width = 34;
            _track.Height = 19;
            _track.CornerRadius = new CornerRadius(9.5);
            _thumb.Width = 15;
            _thumb.Height = 15;
            _thumb.Margin = new Thickness(2, 0, 0, 0);
        }
        else
        {
            _track.Width = 38;
            _track.Height = 22;
            _track.CornerRadius = new CornerRadius(11);
            _thumb.Width = 18;
            _thumb.Height = 18;
            _thumb.Margin = new Thickness(2, 0, 0, 0);
        }
    }

    private void UpdateVisual(bool animate)
    {
        RootToggle.IsChecked = IsOn;
        if (_track is null || _thumbTransform is null) return;

        var targetColor = IsOn
            ? ActiveColor
            : (IsDark
                ? System.Windows.Media.Color.FromArgb(62, 255, 255, 255)
                : System.Windows.Media.Color.FromArgb(46, 0, 0, 0));

        double targetX = IsOn ? (IsCompact ? 15.0 : 16.0) : 0.0;

        if (animate)
        {
            var slideAnim = new DoubleAnimation(targetX, TimeSpan.FromMilliseconds(170))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            };
            _thumbTransform.BeginAnimation(TranslateTransform.XProperty, slideAnim);
        }
        else
        {
            _thumbTransform.BeginAnimation(TranslateTransform.XProperty, null);
            _thumbTransform.X = targetX;
        }

        _track.Background = new SolidColorBrush(targetColor);
    }
}
