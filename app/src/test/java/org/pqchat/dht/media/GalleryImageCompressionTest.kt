package org.pqchat.dht.media

import android.app.Application
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.protocol.AttachmentCodingPlan
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import javax.imageio.ImageIO
import kotlin.random.Random

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class GalleryImageCompressionTest {
    @Test
    fun cameraPhotoIsSampledAndEncodedWithinItsRecordBudget() {
        val source = BufferedImage(4_000, 3_000, BufferedImage.TYPE_INT_RGB)
        val pattern = Random(31)
        for (y in 0 until source.height) {
            for (x in 0 until source.width) {
                source.setRGB(x, y, pattern.nextInt())
            }
        }
        val jpeg = ByteArrayOutputStream().use {
            assertTrue(ImageIO.write(source, "jpeg", it))
            it.toByteArray()
        }
        val budget = AttachmentCodingPlan.maxPayloadBytes(AttachmentCoding.THREE_OF_FIVE)
        var opens = 0
        val png = Png8Compressor.compressAttachment({ opens++; jpeg.inputStream() }, 1_000, 128, budget)
        assertEquals(2, opens)
        assertTrue(png.size <= budget)
        assertTrue(png.copyOfRange(0, 8).contentEquals(Png8Compressor.PNG_MAGIC))
        val dimensions = ByteBuffer.wrap(png, 16, 10)
        val width = dimensions.int
        val height = dimensions.int
        assertTrue(width in 1 until 1_000)
        assertEquals(width * 3 / 4, height)
        assertEquals(8, dimensions.get().toInt())
        assertEquals(3, dimensions.get().toInt())
    }

    @Test
    fun fullHdScreenshotUsesTheSelectedEdgeAndIndexedPalette() {
        val source = BufferedImage(1_920, 1_080, BufferedImage.TYPE_INT_RGB)
        val graphics = source.createGraphics()
        try {
            graphics.color = java.awt.Color.BLUE
            graphics.fillRect(0, 0, 960, 1_080)
            graphics.color = java.awt.Color.WHITE
            graphics.fillRect(1_020, 120, 800, 900)
        } finally {
            graphics.dispose()
        }
        val screenshot = ByteArrayOutputStream().use {
            assertTrue(ImageIO.write(source, "png", it))
            it.toByteArray()
        }
        val png = Png8Compressor.compressAttachment({ screenshot.inputStream() }, 400, 16, 102_400)
        val dimensions = ByteBuffer.wrap(png, 16, 10)
        assertEquals(400, dimensions.int)
        assertEquals(225, dimensions.int)
        assertEquals(8, dimensions.get().toInt())
        assertEquals(3, dimensions.get().toInt())
        assertThrows(IllegalArgumentException::class.java) {
            Png8Compressor.compressAttachment({ byteArrayOf(1, 2, 3).inputStream() }, 400, 16, 102_400)
        }
    }
}
