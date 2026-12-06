using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace ClassIsland.TotpAuthPlugin.AuthorizeProvider;

/// <summary>
/// 一个轻量的圆环倒计时控件：外圈是底色轨道，内圈按 <see cref="Progress"/> 顺时针绘制进度圆弧。
/// </summary>
public class CountdownRing : Control
{
    public static readonly StyledProperty<double> ProgressProperty = AvaloniaProperty.Register<CountdownRing, double>(
        nameof(Progress), 1.0);

    /// <summary>
    /// 剩余比例，1 表示整圈，0 表示走完。
    /// </summary>
    public double Progress
    {
        get => GetValue(ProgressProperty);
        set => SetValue(ProgressProperty, value);
    }

    public static readonly StyledProperty<IBrush> RingBrushProperty = AvaloniaProperty.Register<CountdownRing, IBrush>(
        nameof(RingBrush), Brushes.Green);

    /// <summary>
    /// 进度圆弧的画刷。
    /// </summary>
    public IBrush RingBrush
    {
        get => GetValue(RingBrushProperty);
        set => SetValue(RingBrushProperty, value);
    }

    public static readonly StyledProperty<IBrush> TrackBrushProperty = AvaloniaProperty.Register<CountdownRing, IBrush>(
        nameof(TrackBrush), new SolidColorBrush(Color.Parse("#22808080")));

    /// <summary>
    /// 底色轨道的画刷。
    /// </summary>
    public IBrush TrackBrush
    {
        get => GetValue(TrackBrushProperty);
        set => SetValue(TrackBrushProperty, value);
    }

    public static readonly StyledProperty<double> ThicknessProperty = AvaloniaProperty.Register<CountdownRing, double>(
        nameof(Thickness), 3.0);

    /// <summary>
    /// 圆环线宽。
    /// </summary>
    public double Thickness
    {
        get => GetValue(ThicknessProperty);
        set => SetValue(ThicknessProperty, value);
    }

    static CountdownRing()
    {
        AffectsRender<CountdownRing>(ProgressProperty, RingBrushProperty, TrackBrushProperty, ThicknessProperty);
    }

    public override void Render(DrawingContext context)
    {
        var thickness = Math.Max(1, Thickness);
        var size = Math.Min(Bounds.Width, Bounds.Height);
        if (size <= thickness * 2)
        {
            return;
        }

        var center = new Point(Bounds.Width / 2, Bounds.Height / 2);
        var radius = (size - thickness) / 2;

        context.DrawEllipse(null, new Pen(TrackBrush, thickness), center, radius, radius);

        var sweep = Math.Clamp(Progress, 0, 1) * 360;
        if (sweep <= 0)
        {
            return;
        }

        var pen = new Pen(RingBrush, thickness);
        if (sweep >= 359.5)
        {
            context.DrawEllipse(null, pen, center, radius, radius);
            return;
        }

        var geometry = BuildArcGeometry(center, radius, sweep);
        if (geometry != null)
        {
            context.DrawGeometry(null, pen, geometry);
        }
    }

    /// <summary>
    /// 构造从 12 点方向顺时针扫过 <paramref name="sweep"/> 度的圆弧。
    /// </summary>
    public static StreamGeometry? BuildArcGeometry(Point center, double radius, double sweep)
    {
        if (sweep <= 0 || sweep >= 359.5 || radius <= 0)
        {
            return null;
        }

        const double startAngle = -90;
        var steps = Math.Max(2, (int)Math.Ceiling(sweep)); // 每 1° 一个顶点，44px 的圆环上足够平滑
        var geometry = new StreamGeometry();
        using (var ctx = geometry.Open())
        {
            ctx.BeginFigure(PointAt(center, radius, startAngle), false);
            for (var i = 1; i <= steps; i++)
            {
                ctx.LineTo(PointAt(center, radius, startAngle + sweep * i / steps));
            }

            ctx.EndFigure(false);
        }

        return geometry;
    }

    private static Point PointAt(Point center, double radius, double angleDegrees)
    {
        var radians = angleDegrees * Math.PI / 180;
        return new Point(center.X + radius * Math.Cos(radians), center.Y + radius * Math.Sin(radians));
    }
}
