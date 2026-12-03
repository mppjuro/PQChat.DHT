package org.pqchat.dht.protocol

/** Systematic Reed–Solomon coding for a bounded block of authenticated shards. */
object ErasureCodingEngine {
    /** Maximum number of systematic data shards supported per erasure-coded block. */
    const val MAX_DATA_SHARDS = 8

    /** Maximum total shards (data plus parity) supported per erasure-coded block. */
    const val MAX_TOTAL_SHARDS = 12

    /** Maximum byte length of any single shard in an erasure-coded block. */
    const val MAX_SHARD_BYTES = 800

    private const val FIELD_SIZE = 256
    private const val FIELD_ORDER = FIELD_SIZE - 1
    private const val PRIMITIVE_POLYNOMIAL = 0x11d
    private val logarithms = IntArray(FIELD_SIZE)
    private val exponents = IntArray(FIELD_ORDER * 2)

    init {
        var element = 1
        for (exponent in 0 until FIELD_ORDER) {
            logarithms[element] = exponent
            exponents[exponent] = element
            element = element shl 1
            if (element >= FIELD_SIZE) element = element xor PRIMITIVE_POLYNOMIAL
        }
        for (exponent in FIELD_ORDER until exponents.size) {
            exponents[exponent] = exponents[exponent - FIELD_ORDER]
        }
    }

    /** Returns the padded data shards followed by parity shards in wire index order. */
    fun encode(payload: ByteArray, dataShards: Int, totalShards: Int): List<ByteArray> {
        require(validDimensions(dataShards, totalShards, payload.size)) { "Invalid erasure block dimensions" }
        val shardSize = shardSize(payload.size, dataShards)
        val shards = List(totalShards) { ByteArray(shardSize) }
        for (index in 0 until dataShards) {
            val start = index * shardSize
            if (start >= payload.size) break
            payload.copyInto(shards[index], startIndex = start, endIndex = minOf(start + shardSize, payload.size))
        }
        val sources = shards.subList(0, dataShards)
        for (index in dataShards until totalShards) {
            combineInto(shards[index], 0, shardSize, generatorRow(index, dataShards), sources)
        }
        return shards
    }

    /** Recovers from indexed, authenticated shards. Missing or invalid blocks return null. */
    fun recover(shards: List<ByteArray?>, dataShards: Int, totalShards: Int, payloadSize: Int): ByteArray? {
        if (!validDimensions(dataShards, totalShards, payloadSize) || shards.size != totalShards) return null
        val shardSize = shardSize(payloadSize, dataShards)
        val selected = ArrayList<Int>(dataShards)
        for ((index, shard) in shards.withIndex()) {
            if (shard == null) continue
            if (shard.size != shardSize) return null
            if (selected.size < dataShards) selected.add(index)
        }
        if (selected.size < dataShards) return null

        val sources = selected.map { checkNotNull(shards[it]) }
        val decodingRows = if (selected.last() < dataShards) null else {
            invertMatrix(Array(dataShards) { generatorRow(selected[it], dataShards) })
        }
        val payload = ByteArray(payloadSize)
        for (index in 0 until dataShards) {
            val start = index * shardSize
            if (start >= payloadSize) break
            val length = minOf(shardSize, payloadSize - start)
            val original = shards[index]
            if (original != null) {
                original.copyInto(payload, destinationOffset = start, endIndex = length)
            } else {
                combineInto(payload, start, length, checkNotNull(decodingRows)[index], sources)
            }
        }
        return payload
    }

    private fun validDimensions(dataShards: Int, totalShards: Int, payloadSize: Int): Boolean =
        dataShards in 1..MAX_DATA_SHARDS && totalShards in dataShards..MAX_TOTAL_SHARDS &&
            payloadSize in 1..(dataShards * MAX_SHARD_BYTES)

    private fun shardSize(payloadSize: Int, dataShards: Int): Int = (payloadSize + dataShards - 1) / dataShards

    private fun generatorRow(index: Int, dataShards: Int): IntArray = if (index < dataShards) {
        IntArray(dataShards).also { it[index] = 1 }
    } else {
        // Identity above a Cauchy matrix gives invertible rows for any K distinct indexes.
        IntArray(dataShards) { column -> inverse(index xor column) }
    }

    private fun combineInto(
        output: ByteArray,
        offset: Int,
        length: Int,
        coefficients: IntArray,
        sources: List<ByteArray>
    ) {
        for ((index, coefficient) in coefficients.withIndex()) {
            if (coefficient == 0) continue
            val source = sources[index]
            for (position in 0 until length) {
                val value = multiply(coefficient, source[position].toInt() and 0xff)
                val outputIndex = offset + position
                output[outputIndex] = (output[outputIndex].toInt() xor value).toByte()
            }
        }
    }

    private fun invertMatrix(matrix: Array<IntArray>): Array<IntArray> {
        val size = matrix.size
        val rows = Array(size) { index ->
            matrix[index].copyOf(size * 2).also { it[size + index] = 1 }
        }
        for (column in 0 until size) {
            val pivot = (column until size).first { rows[it][column] != 0 }
            val pivotRow = rows[pivot]
            rows[pivot] = rows[column]
            rows[column] = pivotRow
            val scale = inverse(pivotRow[column])
            for (entry in column until pivotRow.size) pivotRow[entry] = multiply(pivotRow[entry], scale)

            for ((index, row) in rows.withIndex()) {
                val factor = row[column]
                if (index == column || factor == 0) continue
                for (entry in column until row.size) {
                    row[entry] = row[entry] xor multiply(factor, pivotRow[entry])
                }
            }
        }
        return Array(size) { rows[it].copyOfRange(size, size * 2) }
    }

    private fun multiply(left: Int, right: Int): Int =
        if (left == 0 || right == 0) 0 else exponents[logarithms[left] + logarithms[right]]

    private fun inverse(value: Int): Int = exponents[FIELD_ORDER - logarithms[value]]
}
