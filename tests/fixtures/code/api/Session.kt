import java.io.InputStream
import java.io.ObjectInputStream

class SafeInput(input: InputStream) : ObjectInputStream(input)

fun readSession(input: InputStream): Any? {
    val a = ObjectInputStream(input).readObject()
    val b = java.io.ObjectInputStream(input).readObject()
    ObjectInputStream(input).use { it.readObject() }
    val c = HardenedObjectInputStream(input).readObject()
    return a ?: b ?: c
}
fun readAgain(input: InputStream) = input.use {
    ObjectInputStream(it).readObject()
}
