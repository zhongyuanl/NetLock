using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using NetLockWin.Core;

namespace NetLockWin.App.Services;

/// <summary>
/// F-24 / F-31: Pure GDI+ vector geometry renderer matching MenuBarIconRenderer (NetLockLogoView.swift)
/// and design/netlock-logo.svg 1:1.
/// Renders crisp 4-state DPI-aware taskbar tray icons (Trusted / Standby / Off / Lockdown)
/// and multi-resolution full-color NetLock .ico files without external raster images or emojis.
/// </summary>
public static class IconRenderer
{
    private const int SM_CXSMICON = 49;

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    public static Icon CreateTrayIcon(ProtectionUiState state, bool taskbarIsLight)
    {
        int[] sizes = { 16, 20, 24, 32, 48 };
        int preferred = 32;
        try
        {
            int sm = GetSystemMetrics(SM_CXSMICON);
            if (sm >= 16 && sm <= 64) preferred = sm;
        }
        catch { }

        using var ms = new MemoryStream();
        WriteMultiSizeIco(ms, sizes, sz => RenderTrayIconBitmap(sz, state, taskbarIsLight));
        ms.Position = 0;
        using var multi = new Icon(ms, new Size(preferred, preferred));
        return (Icon)multi.Clone();
    }

    public static Bitmap RenderTrayIconBitmap(int size, ProtectionUiState state, bool taskbarIsLight)
    {
        var bmp = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        g.Clear(Color.Transparent);

        bool isLockdown = state == ProtectionUiState.Lockdown;
        bool filled = state == ProtectionUiState.Trusted || isLockdown;

        Color fg = isLockdown
            ? Color.FromArgb(255, 255, 59, 48)
            : (taskbarIsLight ? Color.FromArgb(255, 28, 28, 30) : Color.White);

        // 1:1 18x18 optical coordinate space matching macOS MenuBarIconRenderer & windows-ui-preview.html
        float s = size / 18.0f;

        // 1. Symmetric padlock shackle (open on the right when Off)
        using (var shacklePen = new Pen(fg, Math.Max(1.25f, 1.7f * s))
        {
            StartCap = LineCap.Round,
            EndCap = LineCap.Round,
            LineJoin = LineJoin.Round
        })
        using (var shacklePath = new GraphicsPath())
        {
            shacklePath.AddLine(5.7f * s, 7.8f * s, 5.7f * s, 5.3f * s);
            shacklePath.AddBezier(5.7f * s, 5.3f * s, 5.7f * s, 3.7f * s, 7.1f * s, 2.6f * s, 9.0f * s, 2.6f * s);
            shacklePath.AddBezier(9.0f * s, 2.6f * s, 10.9f * s, 2.6f * s, 12.3f * s, 3.7f * s, 12.3f * s, 5.3f * s);
            if (state != ProtectionUiState.Off)
            {
                shacklePath.AddLine(12.3f * s, 5.3f * s, 12.3f * s, 7.8f * s);
            }
            g.DrawPath(shacklePen, shacklePath);
        }

        // 2. Lock body + clean 1-arc + 1-dot Wi-Fi mark inside body
        if (filled)
        {
            using (var bodyPath = CreateRoundedRect(2.6f * s, 7.4f * s, 12.8f * s, 8.6f * s, 2.3f * s))
            using (var bodyBrush = new SolidBrush(fg))
            {
                g.FillPath(bodyBrush, bodyPath);
            }

            // Cut crisp transparent Wi-Fi arc & dot out of the solid body
            g.CompositingMode = CompositingMode.SourceCopy;
            using (var cutArcPen = new Pen(Color.Transparent, Math.Max(1.1f, 1.45f * s))
            {
                StartCap = LineCap.Round,
                EndCap = LineCap.Round
            })
            using (var arcPath = new GraphicsPath())
            {
                arcPath.AddBezier(6.1f * s, 11.3f * s, 7.6f * s, 9.8f * s, 10.4f * s, 9.8f * s, 11.9f * s, 11.3f * s);
                g.DrawPath(cutArcPen, arcPath);
            }
            using (var cutDotBrush = new SolidBrush(Color.Transparent))
            {
                g.FillEllipse(cutDotBrush, 8.1f * s, 12.8f * s, 1.8f * s, 1.8f * s);
            }
            g.CompositingMode = CompositingMode.SourceOver;
        }
        else
        {
            using (var bodyPath = CreateRoundedRect(3.3f * s, 8.1f * s, 11.4f * s, 7.2f * s, 1.9f * s))
            using (var bodyPen = new Pen(fg, Math.Max(1.2f, 1.65f * s)) { LineJoin = LineJoin.Round })
            {
                g.DrawPath(bodyPen, bodyPath);
            }

            using (var arcPen = new Pen(fg, Math.Max(1.05f, 1.4f * s))
            {
                StartCap = LineCap.Round,
                EndCap = LineCap.Round
            })
            using (var arcPath = new GraphicsPath())
            {
                arcPath.AddBezier(6.2f * s, 11.3f * s, 7.6f * s, 10.0f * s, 10.4f * s, 10.0f * s, 11.8f * s, 11.3f * s);
                g.DrawPath(arcPen, arcPath);
            }
            using (var dotBrush = new SolidBrush(fg))
            {
                g.FillEllipse(dotBrush, 8.1f * s, 12.7f * s, 1.8f * s, 1.8f * s);
            }
        }

        return bmp;
    }

    public static void SaveFullAppIcon(string icoPath)
    {
        var dir = Path.GetDirectoryName(icoPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        int[] sizes = { 16, 24, 32, 48, 64, 128, 256 };
        using var fs = new FileStream(icoPath, FileMode.Create, FileAccess.Write);
        WriteMultiSizeIco(fs, sizes, RenderAppLogoBitmap);
    }

    private static void WriteMultiSizeIco(Stream output, int[] sizes, Func<int, Bitmap> renderSize)
    {
        var pngBlobs = new List<(int Size, byte[] PngBytes)>();
        foreach (int sz in sizes)
        {
            using var bmp = renderSize(sz);
            using var ms = new MemoryStream();
            bmp.Save(ms, System.Drawing.Imaging.ImageFormat.Png);
            pngBlobs.Add((sz, ms.ToArray()));
        }

        using var bw = new BinaryWriter(output, Encoding.UTF8, leaveOpen: true);
        bw.Write((ushort)0); // reserved
        bw.Write((ushort)1); // type = 1 (ICO)
        bw.Write((ushort)pngBlobs.Count);

        int offset = 6 + (16 * pngBlobs.Count);
        foreach (var (sz, blob) in pngBlobs)
        {
            bw.Write((byte)(sz >= 256 ? 0 : sz));
            bw.Write((byte)(sz >= 256 ? 0 : sz));
            bw.Write((byte)0); // palette
            bw.Write((byte)0); // reserved
            bw.Write((ushort)1); // planes
            bw.Write((ushort)32); // bpp
            bw.Write((uint)blob.Length);
            bw.Write((uint)offset);
            offset += blob.Length;
        }

        foreach (var (_, blob) in pngBlobs)
        {
            bw.Write(blob);
        }
        bw.Flush();
    }

    private static Bitmap RenderAppLogoBitmap(int size)
    {
        var bmp = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        g.Clear(Color.Transparent);

        float s = size / 1024f;
        using (var bgPath = CreateRoundedRect(0, 0, size, size, 228f * s))
        using (var bgBrush = new LinearGradientBrush(
            new PointF(0, 0),
            new PointF(size, size),
            Color.FromArgb(255, 34, 145, 255),
            Color.FromArgb(255, 0, 80, 208)))
        {
            g.FillPath(bgBrush, bgPath);
        }

        // Exact symmetric Bezier shackle matching design/netlock-logo.svg & VectorLogo.xaml
        using (var shacklePen = new Pen(Color.White, Math.Max(1.4f, 70f * s))
        {
            StartCap = LineCap.Round,
            EndCap = LineCap.Round,
            LineJoin = LineJoin.Round
        })
        using (var shacklePath = new GraphicsPath())
        {
            shacklePath.AddLine(354f * s, 446f * s, 354f * s, 346f * s);
            shacklePath.AddBezier(354f * s, 346f * s, 354f * s, 248f * s, 424f * s, 186f * s, 512f * s, 186f * s);
            shacklePath.AddBezier(512f * s, 186f * s, 600f * s, 186f * s, 670f * s, 248f * s, 670f * s, 346f * s);
            shacklePath.AddLine(670f * s, 346f * s, 670f * s, 446f * s);
            g.DrawPath(shacklePen, shacklePath);
        }

        using (var bodyPath = CreateRoundedRect(252f * s, 434f * s, 520f * s, 394f * s, 92f * s))
        using (var bodyBrush = new SolidBrush(Color.White))
        {
            g.FillPath(bodyBrush, bodyPath);
        }

        var green = Color.FromArgb(255, 16, 185, 129);
        using (var wifiPen = new Pen(green, Math.Max(1.2f, 38f * s)) { StartCap = LineCap.Round, EndCap = LineCap.Round })
        {
            using var arc1 = new GraphicsPath();
            arc1.AddBezier(376f * s, 576f * s, 414f * s, 538f * s, 460f * s, 518f * s, 512f * s, 518f * s);
            arc1.AddBezier(512f * s, 518f * s, 564f * s, 518f * s, 610f * s, 538f * s, 648f * s, 576f * s);
            g.DrawPath(wifiPen, arc1);

            using var arc2 = new GraphicsPath();
            arc2.AddBezier(432f * s, 636f * s, 454f * s, 614f * s, 481f * s, 602f * s, 512f * s, 602f * s);
            arc2.AddBezier(512f * s, 602f * s, 543f * s, 602f * s, 570f * s, 614f * s, 592f * s, 636f * s);
            g.DrawPath(wifiPen, arc2);
        }
        using (var dotBrush = new SolidBrush(green))
        {
            float r = Math.Max(1.2f, 28f * s);
            g.FillEllipse(dotBrush, 512f * s - r, 730f * s - r, r * 2f, r * 2f);
        }

        return bmp;
    }

    private static GraphicsPath CreateRoundedRect(float x, float y, float w, float h, float r)
    {
        float d = Math.Min(r * 2f, Math.Min(w, h));
        var path = new GraphicsPath();
        path.AddArc(x, y, d, d, 180, 90);
        path.AddArc(x + w - d, y, d, d, 270, 90);
        path.AddArc(x + w - d, y + h - d, d, d, 0, 90);
        path.AddArc(x, y + h - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }
}
