using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace NetLockWin.Setup;

public partial class App : System.Windows.Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        string? captureDir = null;
        string? customDir = null;
        for (int i = 0; i < e.Args.Length - 1; i++)
        {
            if (e.Args[i].Equals("--capture-dir", StringComparison.OrdinalIgnoreCase))
            {
                captureDir = e.Args[i + 1];
            }
            if (e.Args[i].Equals("--dir", StringComparison.OrdinalIgnoreCase))
            {
                customDir = e.Args[i + 1];
            }
        }

        if (!string.IsNullOrWhiteSpace(captureDir))
        {
            var win = new MainWindow(isUninstallMode: false);
            win.Show();
            Directory.CreateDirectory(captureDir);

            async Task CaptureStep(int step, string fileName)
            {
                win.ShowDemoStepForCapture(step);
                await Dispatcher.Yield(DispatcherPriority.ApplicationIdle);
                await Task.Delay(250);
                var rtb = new RenderTargetBitmap(680 * 2, 450 * 2, 192, 192, PixelFormats.Pbgra32);
                rtb.Render(win.RootFrame);
                var enc = new PngBitmapEncoder();
                enc.Frames.Add(BitmapFrame.Create(rtb));
                using var fs = new FileStream(Path.Combine(captureDir, fileName), FileMode.Create, FileAccess.Write);
                enc.Save(fs);
            }

            await CaptureStep(1, "06_installer_step1_welcome.png");
            await CaptureStep(2, "07_installer_step2_progress.png");
            await CaptureStep(3, "08_installer_step3_complete.png");

            win.Close();
            Shutdown(0);
            return;
        }

        if (e.Args.Contains("--install-silent", StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                await InstallerEngine.InstallAsync(customDir ?? InstallerEngine.DefaultInstallDir, launchAtBoot: true, (_, _, _) => { });
                Shutdown(0);
            }
            catch (Exception ex)
            {
                File.WriteAllText(Path.Combine(Path.GetTempPath(), "netlock_setup_error.txt"), ex.ToString());
                Shutdown(1);
            }
            return;
        }

        if (e.Args.Contains("--uninstall-silent", StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                await InstallerEngine.UninstallAsync(customDir, (_, _, _) => { });
                Shutdown(0);
            }
            catch (Exception ex)
            {
                File.WriteAllText(Path.Combine(Path.GetTempPath(), "netlock_uninstall_error.txt"), ex.ToString());
                Shutdown(1);
            }
            return;
        }

        bool isUninstall = e.Args.Contains("--uninstall", StringComparer.OrdinalIgnoreCase);
        var mainWin = new MainWindow(isUninstall);
        mainWin.Show();
    }
}
