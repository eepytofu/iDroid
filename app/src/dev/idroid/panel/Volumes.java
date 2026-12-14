// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.StandardCopyOption;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Inactive volumes live outside the guest root. Only the active one occupies private/var. */
final class Volumes {
    // Long transfers serialize with one another. Boot only takes the short journal lock.
    static final ExecutorService transfers = Executors.newSingleThreadExecutor();
    static File store(File home) { return new File(home, "profiles"); }

    static String name(String value) throws IOException {
        if (!value.matches("[\\p{L}0-9_-]{1,32}")) throw new IOException("Invalid environment name");
        return value;
    }

    static String active(File home) throws IOException {
        File f = new File(store(home), ".active");
        return f.exists() ? name(read(f)) : "Default";
    }

    private static String read(File f) throws IOException {
        return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
    }

    private static void mark(File dir, String file, String text) throws IOException {
        File temp = new File(dir, ".tmp");
        try (FileOutputStream out = new FileOutputStream(temp)) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.getFD().sync();
        }
        Files.move(temp.toPath(), new File(dir, file).toPath(), StandardCopyOption.ATOMIC_MOVE);
    }

    private static void move(File src, File dest) throws IOException {
        if (!Files.isDirectory(src.toPath(), LinkOption.NOFOLLOW_LINKS)
                || Files.exists(dest.toPath(), LinkOption.NOFOLLOW_LINKS) || !src.renameTo(dest))
            throw new IOException("Cannot move environment " + src.getName());
    }

    static void add(File home, String id) throws IOException {
        File dir = store(home);
        Files.createDirectories(dir.toPath());
        if (active(home).equals(name(id))) throw new IOException("Environment already active");
        move(new File(home, "backup.stage"), new File(dir, id));
    }

    private static boolean volume(File f) {
        return Files.isDirectory(f.toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    private static boolean exists(File f) {
        return Files.exists(f.toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    static synchronized void select(File home, String id) throws IOException {
        File dir = store(home);
        String old = active(home);
        if (old.equals(name(id)) || !volume(new File(dir, id)) || !volume(new File(home, "root/private/var"))
                || exists(new File(dir, old)) || exists(new File(dir, ".pending")))
            throw new IOException("Cannot switch environments");
        mark(dir, ".pending", old + "\n" + id);
        recover(home);
    }

    // The app may die between renames. Resume from the directory state before
    // boot or the first inbox write, without replacing an existing volume.
    static synchronized void recover(File home) throws IOException {
        File dir = store(home), journal = new File(dir, ".pending");
        if (!journal.exists()) return;
        String[] pair = read(journal).split("\n", -1);
        if (pair.length != 2) throw new IOException("Invalid switch journal");
        File old = new File(dir, name(pair[0])), next = new File(dir, name(pair[1]));
        File live = new File(home, "root/private/var");
        if (!Files.isDirectory(live.getParentFile().toPath(), LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Invalid volume parent");
        if (old.equals(next)) throw new IOException("Invalid switch journal");
        boolean before = !exists(old) && volume(live) && volume(next);
        boolean between = volume(old) && !exists(live) && volume(next);
        boolean after = volume(old) && volume(live) && !exists(next);
        if (!before && !between && !after) throw new IOException("Ambiguous volume state");
        if (before) move(live, old);
        if (before || between) move(next, live);
        mark(dir, ".active", pair[1]);
        Files.delete(journal.toPath());
    }
}
