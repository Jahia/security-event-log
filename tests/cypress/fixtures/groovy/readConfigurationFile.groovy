import groovy.json.JsonOutput

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Paths

// Gives the tests the lines of the configuration file of the module, as a JSON text. The file holds
// no credential. A test reads it to prove that a save of the settings went to the file, and that
// the first line, which keeps the file at the next start of the module, is still there.
def file = Paths.get(System.getProperty("karaf.etc"), "org.jahia.community.securityeventlog.cfg")
def lines = Files.exists(file) ? Files.readAllLines(file, StandardCharsets.UTF_8) : []
setResult(JsonOutput.toJson([file: file.toString(), lines: lines]))
