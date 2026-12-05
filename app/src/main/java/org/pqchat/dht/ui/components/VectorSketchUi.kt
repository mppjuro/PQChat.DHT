package org.pqchat.dht.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Undo
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import org.pqchat.dht.media.VectorSketchCodec
import org.pqchat.dht.media.VectorSketchCodec.SketchPoint
import org.pqchat.dht.media.VectorSketchCodec.SketchStroke
import org.pqchat.dht.media.VectorSketchCodec.VectorSketch
import org.pqchat.dht.ui.theme.AmberWarning
import org.pqchat.dht.ui.theme.CrimsonDanger
import org.pqchat.dht.ui.theme.ElectricGreen
import org.pqchat.dht.ui.theme.LocalAppColors
import org.pqchat.dht.ui.theme.NeonCyan

private val DefaultSketchCanvasBg = Color(0xFF0E141B)

/**
 * Pure Compose vector renderer for [VectorSketch] strokes inside bubbles,
 * composer previews, and full-screen inspection dialogs.
 */
@Composable
fun VectorSketchCanvasView(
    sketch: VectorSketch,
    modifier: Modifier = Modifier,
    backgroundColor: Color = DefaultSketchCanvasBg
) {
    val ratio = (sketch.canvasWidth.toFloat() / sketch.canvasHeight.toFloat()).coerceIn(0.5f, 2.5f)
    Canvas(
        modifier = modifier
            .aspectRatio(ratio)
            .clip(RoundedCornerShape(8.dp))
            .background(backgroundColor)
    ) {
        val w = size.width
        val h = size.height
        val scaleFactor = w / sketch.canvasWidth.toFloat().coerceAtLeast(1f)

        for (stroke in sketch.strokes) {
            if (stroke.points.isEmpty()) continue
            val color = Color(VectorSketchCodec.PALETTE_ARGB[stroke.colorIndex.coerceIn(0, VectorSketchCodec.PALETTE_ARGB.lastIndex)])
            val baseWidth = VectorSketchCodec.STROKE_WIDTHS_PX[stroke.widthIndex.coerceIn(0, VectorSketchCodec.STROKE_WIDTHS_PX.lastIndex)]
            val strokePx = (baseWidth * scaleFactor).coerceAtLeast(1.5f)

            if (stroke.points.size == 1) {
                val p = stroke.points[0]
                drawCircle(
                    color = color,
                    radius = strokePx / 2f,
                    center = Offset(p.x.coerceIn(0f, 1f) * w, p.y.coerceIn(0f, 1f) * h)
                )
            } else {
                val path = Path()
                val first = stroke.points[0]
                path.moveTo(first.x.coerceIn(0f, 1f) * w, first.y.coerceIn(0f, 1f) * h)
                for (i in 1 until stroke.points.size) {
                    val p = stroke.points[i]
                    path.lineTo(p.x.coerceIn(0f, 1f) * w, p.y.coerceIn(0f, 1f) * h)
                }
                drawPath(
                    path = path,
                    color = color,
                    style = Stroke(
                        width = strokePx,
                        cap = StrokeCap.Round,
                        join = StrokeJoin.Round
                    )
                )
            }
        }
    }
}

/**
 * Interactive single-frame hand-drawn vector sketch composer showing:
 * - Touch drawing surface (`Draw` vs exact `Encoded Preview` after Ramer-Douglas-Peucker budgeting)
 * - Live quality fidelity score (%)
 * - Live remaining bytes within the available single-frame binary budget
 */
@Composable
fun VectorSketchComposerDialog(
    onDismiss: () -> Unit,
    onSend: (VectorSketch) -> Unit,
    maxBinaryBytes: Int = VectorSketchCodec.MAX_BINARY_BUDGET_BYTES
) {
    val appColors = LocalAppColors.current
    val committedStrokes = remember { mutableStateListOf<SketchStroke>() }
    var activePoints by remember { mutableStateOf<List<SketchPoint>>(emptyList()) }
    var selectedColorIndex by remember { mutableIntStateOf(0) }
    var selectedWidthIndex by remember { mutableIntStateOf(1) }
    var showEncodedPreview by remember { mutableStateOf(false) }

    val allStrokes = remember(committedStrokes.size, activePoints) {
        if (activePoints.isNotEmpty()) {
            committedStrokes.toList() + SketchStroke(
                colorIndex = selectedColorIndex,
                widthIndex = selectedWidthIndex,
                points = activePoints
            )
        } else {
            committedStrokes.toList()
        }
    }

    val rawSketch = remember(allStrokes) {
        VectorSketch(
            canvasWidth = VectorSketchCodec.DEFAULT_CANVAS_WIDTH,
            canvasHeight = VectorSketchCodec.DEFAULT_CANVAS_HEIGHT,
            strokes = allStrokes
        )
    }
    val encoded = remember(rawSketch, maxBinaryBytes) {
        VectorSketchCodec.simplifyAndEncodeToBudget(rawSketch, maxBinaryBytes)
    }

    val bytesBadgeColor = when {
        encoded.remainingBinaryBytes >= 150 -> ElectricGreen
        encoded.remainingBinaryBytes >= 40 -> AmberWarning
        else -> CrimsonDanger
    }
    val qualityBadgeColor = when {
        encoded.qualityScorePercent >= 85 -> ElectricGreen
        encoded.qualityScorePercent >= 60 -> AmberWarning
        else -> CrimsonDanger
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp)
                .testTag("vector_sketch_composer_dialog"),
            shape = RoundedCornerShape(16.dp),
            color = appColors.surface,
            border = BorderStroke(1.dp, NeonCyan.copy(alpha = 0.5f))
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text(
                            text = "Single-Frame Vector Sketch",
                            style = MaterialTheme.typography.titleMedium,
                            color = NeonCyan,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Max 1 BEP-44 DHT record (900 B) per recipient",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary
                        )
                    }
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Default.Close, contentDescription = "Close")
                    }
                }

                // Live Quality Preview & Remaining Bytes Budget Bar
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Surface(
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(8.dp),
                        color = qualityBadgeColor.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, qualityBadgeColor.copy(alpha = 0.5f))
                    ) {
                        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
                            Text(
                                text = "Quality Preview: ${encoded.qualityScorePercent}%",
                                style = MaterialTheme.typography.labelMedium,
                                color = qualityBadgeColor,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "${encoded.originalPointCount} -> ${encoded.encodedPointCount} pts",
                                style = MaterialTheme.typography.labelSmall,
                                color = appColors.textSecondary,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }

                    Surface(
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(8.dp),
                        color = bytesBadgeColor.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, bytesBadgeColor.copy(alpha = 0.5f))
                    ) {
                        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
                            Text(
                                text = "${encoded.remainingBinaryBytes} B remaining",
                                style = MaterialTheme.typography.labelMedium,
                                color = bytesBadgeColor,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                text = "${encoded.binarySizeBytes}/$maxBinaryBytes B (1 record)",
                                style = MaterialTheme.typography.labelSmall,
                                color = appColors.textSecondary,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }

                // Mode Switch: Draw Canvas vs Local Encoded Quality Preview
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = { showEncodedPreview = false },
                        modifier = Modifier.weight(1f),
                        border = BorderStroke(1.dp, if (!showEncodedPreview) NeonCyan else appColors.textSecondary.copy(alpha = 0.3f))
                    ) {
                        Text(
                            text = "Draw Canvas",
                            color = if (!showEncodedPreview) NeonCyan else appColors.textSecondary
                        )
                    }
                    OutlinedButton(
                        onClick = { showEncodedPreview = true },
                        modifier = Modifier.weight(1f),
                        border = BorderStroke(1.dp, if (showEncodedPreview) ElectricGreen else appColors.textSecondary.copy(alpha = 0.3f))
                    ) {
                        Text(
                            text = "Encoded Preview",
                            color = if (showEncodedPreview) ElectricGreen else appColors.textSecondary
                        )
                    }
                }

                // Interactive Canvas or Encoded Quality Preview
                if (showEncodedPreview) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, ElectricGreen.copy(alpha = 0.6f), RoundedCornerShape(8.dp))
                    ) {
                        VectorSketchCanvasView(
                            sketch = encoded.decodedPreview,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Surface(
                            modifier = Modifier
                                .align(Alignment.TopEnd)
                                .padding(8.dp),
                            color = Color.Black.copy(alpha = 0.65f),
                            shape = RoundedCornerShape(6.dp)
                        ) {
                            Text(
                                text = if (encoded.wasCompressedDeflate) "DEFLATE • ${encoded.qualityScorePercent}%" else "DELTA • ${encoded.qualityScorePercent}%",
                                style = MaterialTheme.typography.labelSmall,
                                color = ElectricGreen,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                        }
                    }
                } else {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, NeonCyan.copy(alpha = 0.45f), RoundedCornerShape(8.dp))
                    ) {
                        val drawingModifier = Modifier
                            .fillMaxWidth()
                            .pointerInput(selectedColorIndex, selectedWidthIndex) {
                                detectTapGestures { offset ->
                                    val nx = (offset.x / size.width.toFloat().coerceAtLeast(1f)).coerceIn(0f, 1f)
                                    val ny = (offset.y / size.height.toFloat().coerceAtLeast(1f)).coerceIn(0f, 1f)
                                    committedStrokes.add(
                                        SketchStroke(
                                            colorIndex = selectedColorIndex,
                                            widthIndex = selectedWidthIndex,
                                            points = listOf(SketchPoint(nx, ny))
                                        )
                                    )
                                }
                            }
                            .pointerInput(selectedColorIndex, selectedWidthIndex) {
                                detectDragGestures(
                                    onDragStart = { startOffset ->
                                        val nx = (startOffset.x / size.width.toFloat().coerceAtLeast(1f)).coerceIn(0f, 1f)
                                        val ny = (startOffset.y / size.height.toFloat().coerceAtLeast(1f)).coerceIn(0f, 1f)
                                        activePoints = listOf(SketchPoint(nx, ny))
                                    },
                                    onDrag = { change, _ ->
                                        change.consume()
                                        val nx = (change.position.x / size.width.toFloat().coerceAtLeast(1f)).coerceIn(0f, 1f)
                                        val ny = (change.position.y / size.height.toFloat().coerceAtLeast(1f)).coerceIn(0f, 1f)
                                        activePoints = activePoints + SketchPoint(nx, ny)
                                    },
                                    onDragEnd = {
                                        if (activePoints.isNotEmpty()) {
                                            committedStrokes.add(
                                                SketchStroke(
                                                    colorIndex = selectedColorIndex,
                                                    widthIndex = selectedWidthIndex,
                                                    points = activePoints
                                                )
                                            )
                                            activePoints = emptyList()
                                        }
                                    },
                                    onDragCancel = {
                                        activePoints = emptyList()
                                    }
                                )
                            }
                        VectorSketchCanvasView(
                            sketch = rawSketch,
                            modifier = drawingModifier
                        )
                    }
                }

                // Color Palette & Width Tools
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        VectorSketchCodec.PALETTE_ARGB.forEachIndexed { idx, argb ->
                            val selected = idx == selectedColorIndex
                            Box(
                                modifier = Modifier
                                    .size(if (selected) 26.dp else 22.dp)
                                    .clip(CircleShape)
                                    .background(Color(argb))
                                    .border(
                                        width = if (selected) 2.dp else 1.dp,
                                        color = if (selected) Color.White else Color.Gray.copy(alpha = 0.5f),
                                        shape = CircleShape
                                    )
                                    .clickable { selectedColorIndex = idx }
                            )
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        VectorSketchCodec.STROKE_WIDTHS_PX.forEachIndexed { idx, width ->
                            val selected = idx == selectedWidthIndex
                            Box(
                                modifier = Modifier
                                    .size(28.dp)
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(if (selected) NeonCyan.copy(alpha = 0.2f) else appColors.surfaceVariant)
                                    .border(
                                        1.dp,
                                        if (selected) NeonCyan else appColors.textSecondary.copy(alpha = 0.25f),
                                        RoundedCornerShape(6.dp)
                                    )
                                    .clickable { selectedWidthIndex = idx },
                                contentAlignment = Alignment.Center
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size((width + 2f).dp.coerceIn(4.dp, 14.dp))
                                        .clip(CircleShape)
                                        .background(if (selected) NeonCyan else appColors.textPrimary)
                                )
                            }
                        }
                    }
                }

                // Action Buttons
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row {
                        IconButton(
                            onClick = {
                                if (committedStrokes.isNotEmpty()) {
                                    committedStrokes.removeAt(committedStrokes.lastIndex)
                                }
                            },
                            enabled = committedStrokes.isNotEmpty()
                        ) {
                            Icon(Icons.AutoMirrored.Filled.Undo, contentDescription = "Undo")
                        }
                        IconButton(
                            onClick = {
                                committedStrokes.clear()
                                activePoints = emptyList()
                            },
                            enabled = committedStrokes.isNotEmpty()
                        ) {
                            Icon(Icons.Default.Delete, contentDescription = "Clear Sketch")
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton(onClick = onDismiss) {
                            Text("Cancel")
                        }
                        Button(
                            onClick = { onSend(rawSketch) },
                            enabled = committedStrokes.isNotEmpty(),
                            colors = ButtonDefaults.buttonColors(containerColor = NeonCyan)
                        ) {
                            Text("Send (1 DHT)", color = Color.Black, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }
    }
}

/**
 * Full-screen dialog displaying a decoded vector sketch message at high magnification.
 */
@Composable
fun VectorSketchFullScreenDialog(
    sketch: VectorSketch,
    onDismiss: () -> Unit
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            shape = RoundedCornerShape(16.dp),
            color = DefaultSketchCanvasBg,
            border = BorderStroke(1.dp, NeonCyan.copy(alpha = 0.6f))
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Vector Sketch (${sketch.strokes.size} strokes • 1 DHT record)",
                        style = MaterialTheme.typography.titleSmall,
                        color = NeonCyan
                    )
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = Color.White)
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                VectorSketchCanvasView(
                    sketch = sketch,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
    }
}
