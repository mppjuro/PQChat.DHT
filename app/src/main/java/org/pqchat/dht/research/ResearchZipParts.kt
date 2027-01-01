package org.pqchat.dht.research

/**
 * Partition ordered research entries using the encoded byte count with one-based part indices.
 * Updating the part count changes the checksum and DEFLATE output of every manifest.
 * Recheck all parts after each split. Every retry increases the number of nonempty
 * parts, so the loop finishes even when a single CSV row cannot fit.
 */
internal fun <T> planResearchParts(
    entries: List<T>,
    limit: Long,
    encodedSize: (List<T>, Int, Int) -> Long
): List<List<T>> {
    require(entries.isNotEmpty() && limit > 0)
    var parts = mutableListOf<List<T>>()
    var start = 0
    for (end in 2..entries.size) {
        val index = parts.size + 1
        if (encodedSize(entries.subList(start, end), index, index) > limit) {
            parts.add(entries.subList(start, end - 1))
            start = end - 1
        }
    }
    parts.add(entries.subList(start, entries.size))

    while (true) {
        val revised = mutableListOf<List<T>>()
        for ((index, part) in parts.withIndex()) {
            if (encodedSize(part, index + 1, parts.size) <= limit) {
                revised.add(part)
            } else {
                require(part.size > 1) { "Research byte limit cannot fit an entry and its manifest" }
                val middle = part.size / 2
                revised.add(part.subList(0, middle))
                revised.add(part.subList(middle, part.size))
            }
        }
        if (revised.size == parts.size) return parts
        parts = revised
    }
}
