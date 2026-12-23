import groovy.json.JsonOutput

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Paths
import java.nio.file.attribute.PosixFilePermissions

// Gives the tests the lines of the security event log from the line FROM_LINE, as a JSON text.
// ISO 8859-1 keeps each byte as one character, so a test can find a byte that is not ASCII.
def file = Paths.get(System.getProperty("jahia.log.dir"), "security-events.log")
def lines = []
def permissions = ""
if (Files.exists(file)) {
    def text = new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1)
    // The writer of the module can be in the middle of a line: only the complete lines count.
    def complete = text.substring(0, text.lastIndexOf("\n") + 1)
    lines = complete.isEmpty() ? [] : complete.split("\n") as List
    permissions = PosixFilePermissions.toString(Files.getPosixFilePermissions(file))
}
int from = Math.min(FROM_LINE as int, lines.size())
setResult(JsonOutput.toJson([
        file       : file.toString(),
        total      : lines.size(),
        permissions: permissions,
        lines      : lines.subList(from, lines.size())
]))
