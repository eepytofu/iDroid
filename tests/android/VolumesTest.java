// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

public class VolumesTest {
    public static void main(String[] args) throws Exception {
        try {
            checkQueue();
        } finally {
            Volumes.transfers.shutdownNow();
        }
        for (int step = 0; step < 4; step++) {
            File home = Files.createTempDirectory("idroid-volume").toFile();
            File live = new File(home, "root/private/var"), store = Volumes.store(home);
            File stage = new File(home, "backup.stage"), old = new File(store, "Default");
            File next = new File(store, "副本");
            if (!live.mkdirs() || !stage.mkdir()) throw new AssertionError();
            Files.createFile(new File(live, "A").toPath());
            Files.createFile(new File(stage, "B").toPath());
            Volumes.add(home, "副本");
            if (step == 0) Volumes.select(home, "副本");
            else {
                Files.write(new File(store, ".pending").toPath(), "Default\n副本".getBytes(StandardCharsets.UTF_8));
                if (step >= 2) Files.move(live.toPath(), old.toPath());
                if (step >= 3) Files.move(next.toPath(), live.toPath());
                Volumes.recover(home);
            }
            Volumes.recover(home);
            if (!Volumes.active(home).equals("副本") || !new File(live, "B").exists()
                    || !new File(old, "A").exists()) throw new AssertionError();
            Volumes.select(home, "Default");
            if (!new File(live, "A").exists() || !new File(next, "B").exists()) throw new AssertionError();
            File journal = new File(store, ".pending");
            Files.write(journal.toPath(), "Default\nmissing".getBytes(StandardCharsets.UTF_8));
            try { Volumes.recover(home); throw new AssertionError("accepted missing target"); }
            catch (IOException expected) { }
            if (!new File(live, "A").exists() || old.exists()) throw new AssertionError("moved active data");
            Files.delete(journal.toPath());
            for (String bad : new String[]{"..", "../escape", "a/b", ".pending", ""}) {
                try { Volumes.name(bad); throw new AssertionError(); }
                catch (IOException expected) { }
            }
            try (java.util.stream.Stream<java.nio.file.Path> paths = Files.walk(home.toPath())) {
                for (java.nio.file.Path path : paths.sorted(java.util.Comparator.reverseOrder())
                        .toArray(java.nio.file.Path[]::new)) Files.delete(path);
            }
        }
        System.out.println("Volume switching and journal recovery passed");
    }

    private static void checkQueue() throws Exception {
        File home = Files.createTempDirectory("idroid-queue").toFile();
        File live = new File(home, "root/private/var");
        File stage = new File(home, "backup.stage");
        if (!live.mkdirs() || !stage.mkdir()) throw new AssertionError();
        Volumes.add(home, "Next");
        CountDownLatch entered = new CountDownLatch(1), resume = new CountDownLatch(1);
        try {
            // A provider read is stalled. A boot can check the journal, but the switch
            // must not take the live volume from an import that started before it.
            Future<Void> write = Volumes.transfers.submit(() -> {
                Volumes.recover(home);
                entered.countDown();
                resume.await();
                Files.createFile(new File(live, "first").toPath());
                return null;
            });
            if (!entered.await(3, TimeUnit.SECONDS)) throw new AssertionError();
            Future<Void> change = Volumes.transfers.submit(() -> {
                Volumes.select(home, "Next");
                return null;
            });
            FutureTask<Void> boot = new FutureTask<>(() -> {
                Volumes.recover(home);
                return null;
            });
            new Thread(boot).start();
            boot.get(3, TimeUnit.SECONDS);
            if (change.isDone()) throw new AssertionError("switch overtook import");
            resume.countDown();
            write.get(3, TimeUnit.SECONDS);
            change.get(3, TimeUnit.SECONDS);
            if (!new File(Volumes.store(home), "Default/first").exists()
                    || new File(live, "first").exists()) throw new AssertionError("wrong volume");
        } finally {
            resume.countDown();
            try (java.util.stream.Stream<java.nio.file.Path> paths = Files.walk(home.toPath())) {
                for (java.nio.file.Path path : paths.sorted(java.util.Comparator.reverseOrder())
                        .toArray(java.nio.file.Path[]::new)) Files.delete(path);
            }
        }
    }
}
