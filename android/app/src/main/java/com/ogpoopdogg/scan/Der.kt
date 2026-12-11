package com.ogpoopdogg.scan

/** Minimal DER reader: enough to walk Android's key-attestation extension. */
class Der(val tagClass: Int, val constructed: Boolean, val tag: Int, val value: ByteArray) {

    fun children(): List<Der> = parseAll(value)
    fun int(): Long = value.fold(if (value.isNotEmpty() && value[0] < 0) -1L else 0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xff) }
    fun bool(): Boolean = value.isNotEmpty() && value[0] != 0.toByte()

    /** For EXPLICIT context tags: the single wrapped element. */
    fun inner(): Der = children().first()

    companion object {
        const val CONTEXT = 2

        fun parseAll(b: ByteArray): List<Der> {
            val out = ArrayList<Der>()
            var p = 0
            while (p < b.size) {
                val (d, next) = parseOne(b, p)
                out.add(d); p = next
            }
            return out
        }

        fun parse(b: ByteArray): Der = parseOne(b, 0).first

        private fun parseOne(b: ByteArray, start: Int): Pair<Der, Int> {
            var p = start
            val first = b[p++].toInt() and 0xff
            val cls = first ushr 6
            val cons = first and 0x20 != 0
            var tag = first and 0x1f
            if (tag == 0x1f) {                    // high-tag-number form
                tag = 0
                while (true) {
                    val x = b[p++].toInt() and 0xff
                    tag = (tag shl 7) or (x and 0x7f)
                    if (x and 0x80 == 0) break
                }
            }
            var len = b[p++].toInt() and 0xff
            if (len and 0x80 != 0) {
                val n = len and 0x7f
                require(n in 1..4) { "bad DER length" }
                len = 0
                repeat(n) { len = (len shl 8) or (b[p++].toInt() and 0xff) }
            }
            require(len >= 0 && p + len <= b.size) { "truncated DER" }
            return Der(cls, cons, tag, b.copyOfRange(p, p + len)) to (p + len)
        }
    }
}
