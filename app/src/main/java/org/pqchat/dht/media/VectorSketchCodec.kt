package org.pqchat.dht.media

import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.protocol.ChunkingEngine
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.Deflater
import java.util.zip.Inflater
import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

/**
 * Compact, dependency-free vector sketch codec designed to encode a hand-drawn
 * multi-stroke illustration into **strictly a single 900-byte BEP-44 DHT frame**.
 *
 * Wire format uses a backwards-compatible `TYPE_TEXT_MESSAGE` (`0x02`) envelope:
 * `"[Vector Sketch]\npqsketch:v1:<base64url>"`
 * so legacy clients that do not recognize vector sketches still decrypt a single
 * readable frame cleanly without protocol desynchronization or crashes.
 */
object VectorSketchCodec {

    const val DEFAULT_CANVAS_WIDTH = 256
    const val DEFAULT_CANVAS_HEIGHT = 192

    const val WIRE_PREFIX = "[Vector Sketch]\npqsketch:v1:"
    const val MAX_BINARY_BUDGET_BYTES = 600
    const val MAX_WIRE_TEXT_BYTES = 828

    private const val MAGIC_0: Byte = 'S'.code.toByte()
    private const val MAGIC_1: Byte = 'K'.code.toByte()
    private const val VERSION_RAW: Byte = 0x01
    private const val VERSION_DEFLATED: Byte = 0x81.toByte()
    private const val MAX_DECOMPRESSED_BODY_BYTES = 4096

    /** Default 8-color vector palette shared by UI composer, renderer, and PNG baseline rasterizer. */
    val PALETTE_ARGB: IntArray = intArrayOf(
        0xFF00E5FF.toInt(), // 0: Neon Cyan
        0xFF00E676.toInt(), // 1: Electric Green
        0xFFBB86FC.toInt(), // 2: Crypto Purple
        0xFFFFAB00.toInt(), // 3: Amber Warning
        0xFFFF5252.toInt(), // 4: Crimson Danger
        0xFFFFFFFF.toInt(), // 5: Crisp White
        0xFF4FC3F7.toInt(), // 6: Sky Blue
        0xFFB2FF59.toInt()  // 7: Lime
    )

    /** 4 discrete normalized stroke widths (indexed 0..3). */
    val STROKE_WIDTHS_PX: FloatArray = floatArrayOf(2.0f, 3.8f, 6.5f, 10.5f)

    data class SketchPoint(
        val x: Float,
        val y: Float
    )

    data class SketchStroke(
        val colorIndex: Int = 0,
        val widthIndex: Int = 1,
        val points: List<SketchPoint>
    )

    data class VectorSketch(
        val canvasWidth: Int = DEFAULT_CANVAS_WIDTH,
        val canvasHeight: Int = DEFAULT_CANVAS_HEIGHT,
        val strokes: List<SketchStroke>
    )

    data class EncodedSketchResult(
        val wireText: String,
        val binaryBytes: ByteArray,
        val decodedPreview: VectorSketch,
        val binarySizeBytes: Int,
        val remainingBinaryBytes: Int,
        val wireTextBytes: Int,
        val remainingWireBytes: Int,
        val qualityScorePercent: Int,
        val originalPointCount: Int,
        val encodedPointCount: Int,
        val encodedStrokeCount: Int,
        val wasCompressedDeflate: Boolean,
        val simplificationEpsilon: Float
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is EncodedSketchResult) return false
            return wireText == other.wireText &&
                binaryBytes.contentEquals(other.binaryBytes) &&
                decodedPreview == other.decodedPreview &&
                qualityScorePercent == other.qualityScorePercent
        }

        override fun hashCode(): Int {
            var result = wireText.hashCode()
            result = 31 * result + binaryBytes.contentHashCode()
            result = 31 * result + decodedPreview.hashCode()
            result = 31 * result + qualityScorePercent
            return result
        }
    }

    data class SketchVsPngCostComparison(
        val vectorBinaryBytes: Int,
        val vectorWireBytes: Int,
        val vectorDhtRecords: Int,
        val vectorDhtPayloadBytes: Int,
        val pngBytes: Int,
        val pngDhtRecords: Int,
        val pngDhtPayloadBytes: Int,
        val dhtRecordSavingsFactor: Double,
        val byteSavingsPercent: Double
    )

    fun isVectorSketchWireText(text: String?): Boolean =
        text != null && text.startsWith(WIRE_PREFIX)

    /**
     * Progressively simplifies [sketch] via Ramer-Douglas-Peucker and deterministic
     * worst-case decimation until the encoded binary representation fits within
     * [maxBinaryBytes] (default `600 B`, `<= 828 B` Base64URL wire text, strictly 1 DHT frame).
     */
    fun simplifyAndEncodeToBudget(
        sketch: VectorSketch,
        maxBinaryBytes: Int = MAX_BINARY_BUDGET_BYTES
    ): EncodedSketchResult {
        val originalStrokes = sketch.strokes
            .map { s ->
                SketchStroke(
                    colorIndex = s.colorIndex.coerceIn(0, PALETTE_ARGB.lastIndex),
                    widthIndex = s.widthIndex.coerceIn(0, STROKE_WIDTHS_PX.lastIndex),
                    points = s.points.map { p ->
                        SketchPoint(p.x.coerceIn(0f, 1f), p.y.coerceIn(0f, 1f))
                    }
                )
            }
            .filter { it.points.isNotEmpty() }

        val originalPointCount = originalStrokes.sumOf { it.points.size }
        if (originalStrokes.isEmpty()) {
            val emptySketch = VectorSketch(sketch.canvasWidth, sketch.canvasHeight, emptyList())
            val emptyBytes = byteArrayOf(MAGIC_0, MAGIC_1, VERSION_RAW, 0)
            val wire = buildWireText(emptyBytes)
            val wireLen = wire.toByteArray(Charsets.UTF_8).size
            return EncodedSketchResult(
                wireText = wire,
                binaryBytes = emptyBytes,
                decodedPreview = emptySketch,
                binarySizeBytes = emptyBytes.size,
                remainingBinaryBytes = maxOf(0, maxBinaryBytes - emptyBytes.size),
                wireTextBytes = wireLen,
                remainingWireBytes = maxOf(0, MAX_WIRE_TEXT_BYTES - wireLen),
                qualityScorePercent = 100,
                originalPointCount = 0,
                encodedPointCount = 0,
                encodedStrokeCount = 0,
                wasCompressedDeflate = false,
                simplificationEpsilon = 0f
            )
        }

        val epsilonLadder = floatArrayOf(0f, 0.004f, 0.008f, 0.014f, 0.022f, 0.035f, 0.055f, 0.08f, 0.12f, 0.18f)
        var chosenBytes: ByteArray? = null
        var chosenDeflated = false
        var chosenEps = 0f

        for (eps in epsilonLadder) {
            val simplified = originalStrokes.mapNotNull { stroke ->
                val pts = if (eps <= 0f) stroke.points else rdpSimplify(stroke.points, eps)
                val quantized = deduplicateQuantized(pts, sketch.canvasWidth, sketch.canvasHeight)
                val capped = if (quantized.size > 255) decimatePoints(quantized, 255) else quantized
                if (capped.isEmpty()) null else stroke.copy(points = capped)
            }.take(255)

            val (bytes, deflated) = encodeBestRepresentation(simplified, sketch.canvasWidth, sketch.canvasHeight)
            chosenBytes = bytes
            chosenDeflated = deflated
            chosenEps = eps
            if (bytes.size <= maxBinaryBytes) {
                break
            }
        }

        // Deterministic worst-case fallback: decimate points per stroke and keep salient strokes
        if (chosenBytes == null || chosenBytes.size > maxBinaryBytes) {
            val maximallySimplified = originalStrokes.mapNotNull { stroke ->
                val pts = rdpSimplify(stroke.points, 0.12f)
                val quantized = deduplicateQuantized(pts, sketch.canvasWidth, sketch.canvasHeight)
                if (quantized.isEmpty()) null else stroke.copy(points = quantized)
            }

            // Rank strokes by visual prominence (arc length + span) so primary strokes survive truncation
            val ranked = maximallySimplified.sortedByDescending { strokeLength(it.points) + 0.25f }

            var fittedBytes: ByteArray? = null
            var fittedDeflated = false
            val capLadder = intArrayOf(16, 10, 6, 4, 2)
            for (ptCap in capLadder) {
                val decimatedAll = ranked.take(255).map { st ->
                    val dec = decimatePoints(st.points, ptCap)
                    st.copy(points = dec)
                }
                val (fullBytes, fullDeflated) = encodeBestRepresentation(decimatedAll, sketch.canvasWidth, sketch.canvasHeight)
                if (fullBytes.size <= maxBinaryBytes) {
                    fittedBytes = fullBytes
                    fittedDeflated = fullDeflated
                    break
                }

                // Binary-search largest stroke prefix fitting within maxBinaryBytes
                var lo = 1
                var hi = decimatedAll.size
                var bestPrefix: Pair<ByteArray, Boolean>? = null
                while (lo <= hi) {
                    val mid = (lo + hi) ushr 1
                    val candidate = encodeBestRepresentation(decimatedAll.take(mid), sketch.canvasWidth, sketch.canvasHeight)
                    if (candidate.first.size <= maxBinaryBytes) {
                        bestPrefix = candidate
                        lo = mid + 1
                    } else {
                        hi = mid - 1
                    }
                }
                if (bestPrefix != null && ptCap <= 6) {
                    fittedBytes = bestPrefix.first
                    fittedDeflated = bestPrefix.second
                    break
                } else if (bestPrefix != null && fittedBytes == null) {
                    fittedBytes = bestPrefix.first
                    fittedDeflated = bestPrefix.second
                }
            }

            if (fittedBytes != null && fittedBytes.size <= maxBinaryBytes) {
                chosenBytes = fittedBytes
                chosenDeflated = fittedDeflated
                chosenEps = 0.25f
            } else {
                // Absolute last resort: single top stroke reduced to start-end segment (8 B)
                val fallbackStroke = listOf(
                    ranked.first().copy(
                        points = decimatePoints(ranked.first().points, 2)
                    )
                )
                val minimal = encodeBestRepresentation(fallbackStroke, sketch.canvasWidth, sketch.canvasHeight)
                chosenBytes = minimal.first
                chosenDeflated = minimal.second
                chosenEps = 0.5f
            }
        }

        val finalBytes = chosenBytes!!
        val wireText = buildWireText(finalBytes)
        val wireTextBytes = wireText.toByteArray(Charsets.UTF_8).size
        val preview = decodeBinary(finalBytes, sketch.canvasWidth, sketch.canvasHeight)
            ?: VectorSketch(sketch.canvasWidth, sketch.canvasHeight, emptyList())
        val encodedPointCount = preview.strokes.sumOf { it.points.size }
        val quality = estimateQualityPercent(
            original = originalStrokes,
            decoded = preview.strokes
        )

        return EncodedSketchResult(
            wireText = wireText,
            binaryBytes = finalBytes,
            decodedPreview = preview,
            binarySizeBytes = finalBytes.size,
            remainingBinaryBytes = maxBinaryBytes - finalBytes.size,
            wireTextBytes = wireTextBytes,
            remainingWireBytes = MAX_WIRE_TEXT_BYTES - wireTextBytes,
            qualityScorePercent = quality,
            originalPointCount = originalPointCount,
            encodedPointCount = encodedPointCount,
            encodedStrokeCount = preview.strokes.size,
            wasCompressedDeflate = chosenDeflated,
            simplificationEpsilon = chosenEps
        )
    }

    fun buildWireText(binaryBytes: ByteArray): String {
        val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(binaryBytes)
        return WIRE_PREFIX + b64
    }

    fun parseWireText(
        text: String?,
        canvasWidth: Int = DEFAULT_CANVAS_WIDTH,
        canvasHeight: Int = DEFAULT_CANVAS_HEIGHT
    ): VectorSketch? {
        if (text == null || !text.startsWith(WIRE_PREFIX)) return null
        val encoded = text.removePrefix(WIRE_PREFIX).trim()
        if (encoded.isEmpty()) return null
        val raw = try {
            Base64.getUrlDecoder().decode(encoded)
        } catch (_: IllegalArgumentException) {
            return null
        }
        return decodeBinary(raw, canvasWidth, canvasHeight)
    }

    internal fun encodeBestRepresentation(
        strokes: List<SketchStroke>,
        canvasWidth: Int,
        canvasHeight: Int
    ): Pair<ByteArray, Boolean> {
        val body = encodeBody(strokes, canvasWidth, canvasHeight)
        val raw = ByteArray(3 + body.size)
        raw[0] = MAGIC_0
        raw[1] = MAGIC_1
        raw[2] = VERSION_RAW
        System.arraycopy(body, 0, raw, 3, body.size)

        val compressedBody = rawDeflate(body)
        if (compressedBody.size < body.size) {
            val deflated = ByteArray(3 + compressedBody.size)
            deflated[0] = MAGIC_0
            deflated[1] = MAGIC_1
            deflated[2] = VERSION_DEFLATED
            System.arraycopy(compressedBody, 0, deflated, 3, compressedBody.size)
            return deflated to true
        }
        return raw to false
    }

    private fun encodeBody(
        strokes: List<SketchStroke>,
        canvasWidth: Int,
        canvasHeight: Int
    ): ByteArray {
        val clippedStrokes = strokes.filter { it.points.isNotEmpty() }.take(255)
        val out = ByteArrayOutputStream(128)
        out.write(clippedStrokes.size)

        val maxX = max(1, canvasWidth - 1)
        val maxY = max(1, canvasHeight - 1)

        for (stroke in clippedStrokes) {
            val pts = stroke.points.take(255)
            val qPts = pts.map { p ->
                val qx = (p.x.coerceIn(0f, 1f) * maxX).roundToInt().coerceIn(0, maxX)
                val qy = (p.y.coerceIn(0f, 1f) * maxY).roundToInt().coerceIn(0, maxY)
                qx to qy
            }

            var canUseNibbleDelta = qPts.size >= 2
            if (canUseNibbleDelta) {
                for (i in 1 until qPts.size) {
                    val dx = qPts[i].first - qPts[i - 1].first
                    val dy = qPts[i].second - qPts[i - 1].second
                    if (abs(dx) > 7 || abs(dy) > 7) {
                        canUseNibbleDelta = false
                        break
                    }
                }
            }

            val styleByte = ((stroke.colorIndex.coerceIn(0, 7) shl 3) or
                (stroke.widthIndex.coerceIn(0, 3) shl 1) or
                (if (canUseNibbleDelta) 1 else 0)) and 0xFF
            out.write(styleByte)
            out.write(qPts.size)

            // Anchor point (2 bytes)
            out.write(qPts[0].first and 0xFF)
            out.write(qPts[0].second and 0xFF)

            if (canUseNibbleDelta) {
                for (i in 1 until qPts.size) {
                    val dx = (qPts[i].first - qPts[i - 1].first) + 7
                    val dy = (qPts[i].second - qPts[i - 1].second) + 7
                    out.write(((dx and 0x0F) shl 4) or (dy and 0x0F))
                }
            } else {
                for (i in 1 until qPts.size) {
                    out.write(qPts[i].first and 0xFF)
                    out.write(qPts[i].second and 0xFF)
                }
            }
        }
        return out.toByteArray()
    }

    fun decodeBinary(
        bytes: ByteArray,
        canvasWidth: Int = DEFAULT_CANVAS_WIDTH,
        canvasHeight: Int = DEFAULT_CANVAS_HEIGHT
    ): VectorSketch? {
        if (bytes.size < 4) return null
        if (bytes[0] != MAGIC_0 || bytes[1] != MAGIC_1) return null

        val body = when (bytes[2]) {
            VERSION_RAW -> bytes.copyOfRange(3, bytes.size)
            VERSION_DEFLATED -> rawInflate(bytes.copyOfRange(3, bytes.size)) ?: return null
            else -> return null
        }

        if (body.isEmpty()) return null
        var pos = 0
        val strokeCount = body[pos++].toInt() and 0xFF
        val maxX = max(1, canvasWidth - 1).toFloat()
        val maxY = max(1, canvasHeight - 1).toFloat()
        val strokes = ArrayList<SketchStroke>(strokeCount)

        for (s in 0 until strokeCount) {
            if (pos + 2 > body.size) return null
            val style = body[pos++].toInt() and 0xFF
            val colorIndex = ((style ushr 3) and 0x07).coerceIn(0, PALETTE_ARGB.lastIndex)
            val widthIndex = ((style ushr 1) and 0x03).coerceIn(0, STROKE_WIDTHS_PX.lastIndex)
            val deltaMode = (style and 0x01) == 1
            val pointCount = body[pos++].toInt() and 0xFF
            if (pointCount <= 0 || pos + 2 > body.size) return null

            var curX = body[pos++].toInt() and 0xFF
            var curY = body[pos++].toInt() and 0xFF
            val pts = ArrayList<SketchPoint>(pointCount)
            pts.add(
                SketchPoint(
                    (curX / maxX).coerceIn(0f, 1f),
                    (curY / maxY).coerceIn(0f, 1f)
                )
            )

            if (deltaMode) {
                if (pos + (pointCount - 1) > body.size) return null
                for (i in 1 until pointCount) {
                    val packed = body[pos++].toInt() and 0xFF
                    val dx = ((packed ushr 4) and 0x0F) - 7
                    val dy = (packed and 0x0F) - 7
                    curX = (curX + dx).coerceIn(0, canvasWidth - 1)
                    curY = (curY + dy).coerceIn(0, canvasHeight - 1)
                    pts.add(SketchPoint((curX / maxX).coerceIn(0f, 1f), (curY / maxY).coerceIn(0f, 1f)))
                }
            } else {
                if (pos + 2 * (pointCount - 1) > body.size) return null
                for (i in 1 until pointCount) {
                    curX = (body[pos++].toInt() and 0xFF).coerceIn(0, canvasWidth - 1)
                    curY = (body[pos++].toInt() and 0xFF).coerceIn(0, canvasHeight - 1)
                    pts.add(SketchPoint((curX / maxX).coerceIn(0f, 1f), (curY / maxY).coerceIn(0f, 1f)))
                }
            }
            strokes.add(SketchStroke(colorIndex = colorIndex, widthIndex = widthIndex, points = pts))
        }

        return VectorSketch(
            canvasWidth = canvasWidth,
            canvasHeight = canvasHeight,
            strokes = strokes
        )
    }

    /**
     * Ramer-Douglas-Peucker polyline simplification in normalized `[0, 1]` coordinates.
     */
    fun rdpSimplify(points: List<SketchPoint>, epsilon: Float): List<SketchPoint> {
        if (points.size <= 2 || epsilon <= 0f) return points
        var maxDist = 0f
        var index = 0
        val first = points.first()
        val last = points.last()

        for (i in 1 until points.size - 1) {
            val d = perpendicularDistance(points[i], first, last)
            if (d > maxDist) {
                maxDist = d
                index = i
            }
        }

        return if (maxDist > epsilon) {
            val left = rdpSimplify(points.subList(0, index + 1), epsilon)
            val right = rdpSimplify(points.subList(index, points.size), epsilon)
            left.dropLast(1) + right
        } else {
            listOf(first, last)
        }
    }

    /**
     * Rasterizes a vector sketch into an ARGB pixel array on a dark surface background
     * so we can measure the exact byte and multi-chunk DHT cost of sending the identical
     * drawing as a raster PNG image.
     */
    fun rasterizeToArgbPixels(
        sketch: VectorSketch,
        width: Int = DEFAULT_CANVAS_WIDTH,
        height: Int = DEFAULT_CANVAS_HEIGHT,
        backgroundArgb: Int = 0xFF0E141B.toInt()
    ): IntArray {
        val pixels = IntArray(width * height) { backgroundArgb }
        val maxX = max(1, width - 1)
        val maxY = max(1, height - 1)

        for (stroke in sketch.strokes) {
            if (stroke.points.isEmpty()) continue
            val color = PALETTE_ARGB[stroke.colorIndex.coerceIn(0, PALETTE_ARGB.lastIndex)]
            val radius = max(1, (STROKE_WIDTHS_PX[stroke.widthIndex.coerceIn(0, STROKE_WIDTHS_PX.lastIndex)] / 2f).roundToInt())

            if (stroke.points.size == 1) {
                val px = (stroke.points[0].x.coerceIn(0f, 1f) * maxX).roundToInt()
                val py = (stroke.points[0].y.coerceIn(0f, 1f) * maxY).roundToInt()
                drawDisc(pixels, width, height, px, py, radius, color)
                continue
            }

            for (i in 0 until stroke.points.size - 1) {
                val x0 = (stroke.points[i].x.coerceIn(0f, 1f) * maxX).roundToInt()
                val y0 = (stroke.points[i].y.coerceIn(0f, 1f) * maxY).roundToInt()
                val x1 = (stroke.points[i + 1].x.coerceIn(0f, 1f) * maxX).roundToInt()
                val y1 = (stroke.points[i + 1].y.coerceIn(0f, 1f) * maxY).roundToInt()
                drawThickLine(pixels, width, height, x0, y0, x1, y1, radius, color)
            }
        }
        return pixels
    }

    /**
     * Benchmarks the single-record DHT vector sketch against encoding and chunking the exact
     * same rasterized drawing through [Png8Compressor.encodePng8] and [ChunkingEngine.CHUNK_SIZE].
     */
    fun compareCostWithPng(
        sketch: VectorSketch,
        width: Int = DEFAULT_CANVAS_WIDTH,
        height: Int = DEFAULT_CANVAS_HEIGHT
    ): SketchVsPngCostComparison {
        val encoded = simplifyAndEncodeToBudget(sketch)
        val pixels = rasterizeToArgbPixels(sketch, width, height)
        val pngBytes = Png8Compressor.encodePng8(
            width = width,
            height = height,
            argbPixels = pixels,
            maxColors = 16
        )
        val pngRecords = max(1, (pngBytes.size + ChunkingEngine.CHUNK_SIZE - 1) / ChunkingEngine.CHUNK_SIZE)
        val vectorPayloadBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES
        val pngPayloadBytes = pngRecords * BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES
        val factor = pngPayloadBytes.toDouble() / vectorPayloadBytes.toDouble()
        val wireSavedPct = if (pngBytes.isNotEmpty()) {
            ((pngBytes.size - encoded.wireTextBytes).toDouble() / pngBytes.size.toDouble()) * 100.0
        } else 0.0

        return SketchVsPngCostComparison(
            vectorBinaryBytes = encoded.binarySizeBytes,
            vectorWireBytes = encoded.wireTextBytes,
            vectorDhtRecords = 1,
            vectorDhtPayloadBytes = vectorPayloadBytes,
            pngBytes = pngBytes.size,
            pngDhtRecords = pngRecords,
            pngDhtPayloadBytes = pngPayloadBytes,
            dhtRecordSavingsFactor = factor,
            byteSavingsPercent = wireSavedPct
        )
    }

    private fun estimateQualityPercent(
        original: List<SketchStroke>,
        decoded: List<SketchStroke>
    ): Int {
        if (original.isEmpty()) return 100
        if (decoded.isEmpty()) return 0

        val strokeRatio = decoded.size.toDouble() / original.size.toDouble()
        val origLen = original.sumOf { strokeLength(it.points).toDouble() }.coerceAtLeast(1e-4)
        val decLen = decoded.sumOf { strokeLength(it.points).toDouble() }
        val lenRatio = min(1.0, decLen / origLen)

        // Measure geometric fidelity on surviving prefix of original strokes
        var errSum = 0.0
        var errCount = 0
        val pairCount = min(original.size, decoded.size)
        for (i in 0 until pairCount) {
            val origPts = original[i].points
            val decPts = decoded[i].points
            val step = max(1, origPts.size / 16)
            var j = 0
            while (j < origPts.size) {
                val p = origPts[j]
                var minD = 1.0f
                if (decPts.size == 1) {
                    minD = hypot(p.x - decPts[0].x, p.y - decPts[0].y)
                } else {
                    for (k in 0 until decPts.size - 1) {
                        minD = min(minD, pointToSegmentDistance(p, decPts[k], decPts[k + 1]))
                    }
                }
                errSum += minD
                errCount++
                j += step
            }
        }
        val avgErr = if (errCount > 0) errSum / errCount else 0.0
        val geomFidelity = (1.0 - min(1.0, avgErr / 0.08)).coerceIn(0.0, 1.0)
        val combined = (0.45 * geomFidelity + 0.35 * strokeRatio + 0.20 * lenRatio).coerceIn(0.0, 1.0)
        return (combined * 100.0).roundToInt().coerceIn(0, 100)
    }

    private fun deduplicateQuantized(
        points: List<SketchPoint>,
        canvasWidth: Int,
        canvasHeight: Int
    ): List<SketchPoint> {
        if (points.isEmpty()) return emptyList()
        val maxX = max(1, canvasWidth - 1)
        val maxY = max(1, canvasHeight - 1)
        val out = ArrayList<SketchPoint>(points.size)
        var lastQx = -1
        var lastQy = -1
        for (p in points) {
            val qx = (p.x.coerceIn(0f, 1f) * maxX).roundToInt().coerceIn(0, maxX)
            val qy = (p.y.coerceIn(0f, 1f) * maxY).roundToInt().coerceIn(0, maxY)
            if (qx != lastQx || qy != lastQy) {
                out.add(SketchPoint(qx.toFloat() / maxX, qy.toFloat() / maxY))
                lastQx = qx
                lastQy = qy
            }
        }
        return if (out.isEmpty()) listOf(points.first()) else out
    }

    private fun decimatePoints(points: List<SketchPoint>, targetMax: Int): List<SketchPoint> {
        if (points.size <= targetMax || targetMax < 2) {
            return if (points.size <= targetMax) points else listOf(points.first())
        }
        val out = ArrayList<SketchPoint>(targetMax)
        val lastIdx = points.size - 1
        for (i in 0 until targetMax) {
            val idx = ((i.toLong() * lastIdx) / (targetMax - 1)).toInt()
            out.add(points[idx])
        }
        return out
    }

    private fun strokeLength(points: List<SketchPoint>): Float {
        var total = 0f
        for (i in 0 until points.size - 1) {
            total += hypot(points[i + 1].x - points[i].x, points[i + 1].y - points[i].y)
        }
        return total
    }

    private fun perpendicularDistance(p: SketchPoint, a: SketchPoint, b: SketchPoint): Float {
        val dx = b.x - a.x
        val dy = b.y - a.y
        val lenSq = dx * dx + dy * dy
        if (lenSq <= 1e-9f) return hypot(p.x - a.x, p.y - a.y)
        val cross = abs(dy * p.x - dx * p.y + b.x * a.y - b.y * a.x)
        return cross / kotlin.math.sqrt(lenSq)
    }

    private fun pointToSegmentDistance(p: SketchPoint, a: SketchPoint, b: SketchPoint): Float {
        val dx = b.x - a.x
        val dy = b.y - a.y
        val lenSq = dx * dx + dy * dy
        if (lenSq <= 1e-9f) return hypot(p.x - a.x, p.y - a.y)
        val t = (((p.x - a.x) * dx + (p.y - a.y) * dy) / lenSq).coerceIn(0f, 1f)
        val projX = a.x + t * dx
        val projY = a.y + t * dy
        return hypot(p.x - projX, p.y - projY)
    }

    private fun rawDeflate(input: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_COMPRESSION, true)
        return try {
            deflater.setInput(input)
            deflater.finish()
            val out = ByteArrayOutputStream(input.size.coerceAtLeast(32))
            val buf = ByteArray(512)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n == 0 && deflater.needsInput()) break
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private fun rawInflate(input: ByteArray): ByteArray? {
        val inflater = Inflater(true)
        return try {
            inflater.setInput(input)
            val out = ByteArrayOutputStream()
            val buf = ByteArray(512)
            while (!inflater.finished()) {
                val n = inflater.inflate(buf)
                if (n == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) break
                }
                if (out.size() + n > MAX_DECOMPRESSED_BODY_BYTES) return null
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } catch (_: Exception) {
            null
        } finally {
            inflater.end()
        }
    }

    private fun drawThickLine(
        pixels: IntArray,
        width: Int,
        height: Int,
        x0: Int,
        y0: Int,
        x1: Int,
        y1: Int,
        radius: Int,
        color: Int
    ) {
        var cx = x0
        var cy = y0
        val dx = abs(x1 - x0)
        val sx = if (x0 < x1) 1 else -1
        val dy = -abs(y1 - y0)
        val sy = if (y0 < y1) 1 else -1
        var err = dx + dy
        while (true) {
            drawDisc(pixels, width, height, cx, cy, radius, color)
            if (cx == x1 && cy == y1) break
            val e2 = 2 * err
            if (e2 >= dy) {
                err += dy
                cx += sx
            }
            if (e2 <= dx) {
                err += dx
                cy += sy
            }
        }
    }

    private fun drawDisc(
        pixels: IntArray,
        width: Int,
        height: Int,
        cx: Int,
        cy: Int,
        radius: Int,
        color: Int
    ) {
        val rSq = radius * radius
        for (dy in -radius..radius) {
            val py = cy + dy
            if (py < 0 || py >= height) continue
            for (dx in -radius..radius) {
                if (dx * dx + dy * dy > rSq) continue
                val px = cx + dx
                if (px < 0 || px >= width) continue
                pixels[py * width + px] = color
            }
        }
    }
}
