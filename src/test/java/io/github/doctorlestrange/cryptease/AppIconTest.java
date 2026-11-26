package io.github.doctorlestrange.cryptease;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.awt.Graphics2D;
import java.awt.Image;
import java.awt.image.BufferedImage;
import java.util.List;
import javax.swing.Icon;
import org.junit.jupiter.api.Test;

class AppIconTest {

    @Test
    void loadsBothDarkAndLightSvgWindowIcons() {
        List<Image> darkIcons = AppIcon.createWindowIcons(true);
        List<Image> lightIcons = AppIcon.createWindowIcons(false);

        assertFalse(darkIcons.isEmpty());
        assertFalse(lightIcons.isEmpty());
        assertEquals(darkIcons.size(), lightIcons.size());
    }

    @Test
    void rendersAdaptiveDialogIconFromSvgResources() {
        Icon icon = AppIcon.createDialogIcon(64);
        assertEquals(64, icon.getIconWidth());
        assertEquals(64, icon.getIconHeight());

        BufferedImage img = new BufferedImage(64, 64, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g2 = img.createGraphics();
        icon.paintIcon(null, g2, 0, 0);
        g2.dispose();

        // Center pixel of the padlock should be opaque white; corner should be non-transparent
        assertNotEquals(0, img.getRGB(32, 32));
        assertNotEquals(0, img.getRGB(8, 8));
    }
}
