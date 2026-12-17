// POSITIVE CONTROL (not Snyk Customer code): path traversal, CWE-22/23.
package com.example.wired;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class control_PathTraversal {

    private final File base = new File("/var/app/files");

    @GetMapping("/download")
    public byte[] download(@RequestParam String name) throws IOException {
        File f = new File(base, name);
        return Files.readAllBytes(f.toPath()); // CONTROL:java SINK
    }
}
