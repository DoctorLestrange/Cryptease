package io.github.doctorlestrange.cryptease;

import com.formdev.flatlaf.FlatLaf;
import com.formdev.flatlaf.extras.FlatSVGIcon;
import com.formdev.flatlaf.extras.FlatSVGUtils;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.Image;
import java.net.URL;
import java.util.List;
import java.util.Objects;
import javax.swing.Icon;

/**
 * Loads theme-adaptive SVG application icons from {@code /res/shield_icon_1.svg} (dark)
 * and {@code /res/shield_icon_2.svg} (light).
 */
public final class AppIcon {

    public static final String DARK_ICON_PATH = "/res/shield_icon_1.svg";
    public static final String LIGHT_ICON_PATH = "/res/shield_icon_2.svg";

    private AppIcon() {
    }

    /**
     * Returns multi-resolution application window icons matching the active Look &amp; Feel.
     */
    public static List<Image> createWindowIcons() {
        return createWindowIcons(FlatLaf.isLafDark());
    }

    /**
     * Returns multi-resolution application window icons for dark or light mode.
     */
    public static List<Image> createWindowIcons(boolean dark) {
        return FlatSVGUtils.createWindowIconImages(resourceUrl(dark));
    }

    /**
     * Creates a theme-adaptive SVG {@link Icon} at the requested logical size.
     */
    public static Icon createDialogIcon(int size) {
        FlatSVGIcon darkIcon = new FlatSVGIcon(resourceUrl(true)).derive(size, size);
        FlatSVGIcon lightIcon = new FlatSVGIcon(resourceUrl(false)).derive(size, size);
        return new Icon() {
            @Override
            public void paintIcon(Component c, Graphics g, int x, int y) {
                Icon active = FlatLaf.isLafDark() ? darkIcon : lightIcon;
                active.paintIcon(c, g, x, y);
            }

            @Override
            public int getIconWidth() {
                return size;
            }

            @Override
            public int getIconHeight() {
                return size;
            }
        };
    }

    private static URL resourceUrl(boolean dark) {
        String path = dark ? DARK_ICON_PATH : LIGHT_ICON_PATH;
        return Objects.requireNonNull(
                AppIcon.class.getResource(path),
                "Missing SVG icon resource on classpath: " + path);
    }
}
