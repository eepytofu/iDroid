// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class BackupActivity extends Activity {
    static volatile boolean busy;
    private static final int SAVE = 101, FULL = 102, LOAD = 103, RESTORE = 104, CLONE = 105, SWITCH = 106,
            VERIFY = 107;
    private LinearLayout body;
    private TextView progress;
    private File home;
    private boolean working;
    // Do not persist the password across process death or create a document before confirmation.
    private String exportPassword;
    private long last;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        home = Device.PHONE.home(this);
        ScrollView scroll = new ScrollView(this);
        body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        int pad = (int)(20 * getResources().getDisplayMetrics().density);
        body.setPadding(pad, pad, pad, pad);
        scroll.addView(body);
        setContentView(scroll);
        showMenu();
    }

    private TextView label(String s, int size) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(size);
        t.setPadding(0, 18, 0, 18);
        body.addView(t);
        return t;
    }

    private void button(String s, View.OnClickListener tap) {
        Button b = new Button(this);
        b.setAllCaps(false);
        b.setText(s);
        b.setOnClickListener(tap);
        body.addView(b);
    }

    private void showMenu() {
        body.removeAllViews();
        label(getString(R.string.backup_title), 26);
        label(getString(R.string.backup_info, Device.PHONE.build, Setup.bytes(home.getUsableSpace())), 15);
        if (busy || Device.current(this) != Device.PHONE || DownloadService.running()) {
            label(getString(DownloadService.running() ? R.string.settings_device_busy : R.string.backup_busy), 17);
            return;
        }
        button(getString(R.string.backup_verify), v -> pick(VERIFY));
        if (!Kernel.hasFirmware(this)) {
            button(getString(R.string.restore_full), v -> pick(RESTORE));
            return;
        }
        try {
            label(getString(R.string.backup_active, Volumes.active(home)), 19);
            button(getString(R.string.backup_data), v -> confirm(SAVE, null, null));
            button(getString(R.string.backup_full), v -> confirm(FULL, null, null));
            button(getString(R.string.restore_data), v -> pick(LOAD));
            button(getString(R.string.backup_clone), v -> confirm(CLONE, null, null));
            File[] profiles = Volumes.store(home).listFiles();
            if (profiles != null) {
                Arrays.sort(profiles);
                for (File f : profiles) if (f.isDirectory() && !f.getName().startsWith("."))
                    button(getString(R.string.backup_switch, f.getName()), v -> confirm(SWITCH, null, f.getName()));
            }
        } catch (IOException e) { label(e.getMessage(), 16); }
    }

    private void pick(int op) {
        boolean save = op == SAVE || op == FULL;
        Intent i = new Intent(save ? Intent.ACTION_CREATE_DOCUMENT : Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE).setType(save ? "application/octet-stream" : "*/*");
        if (save) i.putExtra(Intent.EXTRA_TITLE, "iDroid-" + Device.PHONE.build +
                (op == FULL ? "-full-" : "-data-") + System.currentTimeMillis() + ".idroid");
        try { startActivityForResult(i, op); }
        catch (android.content.ActivityNotFoundException e) {
            exportPassword = null;
            label(e.getMessage(), 16);
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        String password = exportPassword;
        exportPassword = null;
        if (result != RESULT_OK || data == null || data.getData() == null ||
                !"content".equals(data.getData().getScheme())) return;
        if (request == SAVE || request == FULL) {
            if (password != null) run(request, data.getData(), password, "");
            else label(getString(R.string.backup_error, getString(R.string.backup_password)), 16);
        } else if (request == LOAD || request == RESTORE || request == VERIFY) confirm(request, data.getData(), null);
    }

    private void confirm(int op, Uri uri, String target) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(48, 12, 48, 0);
        EditText name = new EditText(this), pw = new EditText(this), again = new EditText(this);
        if (op == CLONE || op == LOAD) {
            name.setHint(R.string.backup_name);
            name.setSingleLine();
            box.addView(name);
        }
        for (EditText field : new EditText[]{pw, again}) {
            field.setHint(field == pw ? R.string.backup_password : R.string.backup_repeat);
            field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            field.setSaveEnabled(false);
        }
        boolean save = op == SAVE || op == FULL;
        if (save || uri != null) box.addView(pw);
        if (save) box.addView(again);
        String title = getString(op == VERIFY ? R.string.backup_verify : R.string.backup_title);
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(target == null ? title : getString(R.string.backup_switch, target))
                .setMessage(op == VERIFY ? R.string.backup_verify_info : R.string.backup_confirm).setView(box)
                .setNegativeButton(android.R.string.cancel, null).setPositiveButton(android.R.string.ok, null).show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String id = target == null ? name.getText().toString().trim() : target;
            String pass = pw.getText().toString();
            if (op == CLONE || op == LOAD) {
                try {
                    if (Volumes.active(home).equals(Volumes.name(id)) || new File(Volumes.store(home), id).exists())
                        throw new IOException();
                } catch (IOException e) { name.setError(getString(R.string.backup_name)); return; }
            }
            if ((save || uri != null) && (pass.length() < 8 || pass.length() > 256 || pass.contains("\n"))) {
                pw.setError(getString(R.string.backup_password)); return;
            }
            if (save && !pass.equals(again.getText().toString())) {
                again.setError(getString(R.string.backup_repeat)); return;
            }
            dialog.dismiss();
            if (save) {
                exportPassword = pass;
                pick(op);
            } else if (op == VERIFY) verify(uri, pass);
            else run(op, uri, pass, id);
        });
    }

    private void begin() {
        working = true;
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        body.removeAllViews();
        progress = label(getString(R.string.backup_wait), 20);
        body.addView(new ProgressBar(this));
    }

    // 只读取所选文档，不占用安装队列或内核锁，也不停止正在运行的 iOS。
    private void verify(Uri uri, String password) {
        begin();
        new Thread(() -> {
            String message;
            try (InputStream src = getContentResolver().openInputStream(uri)) {
                if (src == null) throw new IOException();
                message = verifyStream(src, password);
            } catch (Exception e) {
                message = getString(R.string.backup_verify_read);
            }
            String result = message;
            runOnUiThread(() -> {
                working = false;
                if (isFinishing() || isDestroyed()) return;
                getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                showMenu();
                new AlertDialog.Builder(this).setTitle(R.string.backup_verify).setMessage(result)
                        .setPositiveButton(android.R.string.ok, null).show();
            });
        }, "verify backup").start();
    }

    private String verifyStream(InputStream src, String password) throws IOException, InterruptedException {
        Device phone = Device.PHONE;
        String tool = getApplicationInfo().nativeLibraryDir + "/libfwprep.so";
        Process p = new ProcessBuilder(tool, "backup", "verify", phone.model + "/" + phone.build)
                .redirectErrorStream(true).start();
        try {
            // An invalid first block can close stdin before the provider finishes reading.
            IOException failure = null;
            try (OutputStream stdin = p.getOutputStream()) {
                stdin.write((password + "\n").getBytes(StandardCharsets.UTF_8));
                copy(src, stdin);
            } catch (DocumentReadFailure e) {
                // A provider failure makes fwprep see a short stream, not evidence of corruption.
                throw e;
            } catch (IOException e) { failure = e; }
            String line;
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                line = reader.readLine();
            }
            if (p.waitFor() != 0) {
                if ("authentication".equals(line)) return getString(R.string.backup_verify_auth, phone.build);
                if ("invalid".equals(line)) return getString(R.string.backup_verify_invalid);
                throw new IOException();
            }
            if (failure != null) throw failure;
            if (line == null || !line.matches("(full|data) [0-9]+")) throw new IOException();
            long bytes = Long.parseLong(line.substring(5));
            return getString(line.startsWith("full ") ? R.string.backup_verified_full : R.string.backup_verified_data,
                    phone.model, phone.build, Setup.bytes(bytes));
        } finally {
            if (p.isAlive()) p.destroy();
        }
    }

    private void run(int op, Uri uri, String password, String id) {
        if (busy || DownloadService.running() || Device.current(this) != Device.PHONE) { showMenu(); return; }
        busy = true;
        begin();
        Volumes.transfers.execute(() -> {
            boolean restored = false;
            String message = getString(R.string.backup_done);
            try {
                // 等待先前的 IPA 任务时不持有内核锁，离线操作期间才阻止启动和切换设备。
                synchronized (Kernel.class) {
                    if (Device.current(this) != Device.PHONE || DownloadService.running())
                        throw new IOException(getString(R.string.settings_device_busy));
                    Kernel.offline(this);
                    Volumes.recover(home);
                    if (op == SWITCH) Volumes.select(home, id);
                    else {
                        transfer(op, uri, password);
                        restored = op == RESTORE;
                        if (op == LOAD || op == CLONE) Volumes.add(home, id);
                    }
                }
            } catch (Exception e) { message = getString(R.string.backup_error, e.getMessage()); }
            boolean success = restored;
            String result = message;
            runOnUiThread(() -> {
                working = busy = false;
                if (isFinishing() || isDestroyed()) return;
                getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                if (getCallingActivity() != null) {
                    if (success) {
                        setResult(RESULT_OK);
                        finish();
                    } else {
                        showMenu();
                        new AlertDialog.Builder(this).setMessage(result)
                                .setPositiveButton(android.R.string.ok, null).show();
                    }
                    return;
                }
                showMenu();
                new AlertDialog.Builder(this).setMessage(result)
                        .setNegativeButton(android.R.string.cancel, null)
                        .setPositiveButton(R.string.backup_open, (d,w) -> {
                            startActivity(new Intent(this, MainActivity.class)
                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
                            finish();
                        }).show();
            });
        });
    }

    @Override public void onBackPressed() { if (!working) super.onBackPressed(); }

    private void transfer(int op, Uri uri, String password) throws Exception {
        String lib = getApplicationInfo().nativeLibraryDir;
        String action = op == SAVE ? "save-data" : op == FULL ? "save-full" :
                op == LOAD ? "restore-data" : op == RESTORE ? "restore-full" : "clone";
        File errors = new File(getCacheDir(), "backup-error.txt");
        Process p = new ProcessBuilder(lib + "/libfwprep.so", "backup", action,
                Device.PHONE.model + "/" + Device.PHONE.build, lib + "/libikernel.so")
                .directory(home).redirectError(errors).start();
        Exception failure = null;
        try {
            try (OutputStream stdin = p.getOutputStream()) {
                if (op != CLONE) stdin.write((password + "\n").getBytes(StandardCharsets.UTF_8));
                if (op == LOAD || op == RESTORE) {
                    try (InputStream src = getContentResolver().openInputStream(uri)) { copy(src, stdin); }
                }
            }
            try (InputStream stdout = p.getInputStream()) {
                if (op == SAVE || op == FULL) {
                    try (OutputStream dest = getContentResolver().openOutputStream(uri, "wt")) { copy(stdout, dest); }
                }
            }
        } catch (Exception e) {
            failure = e;
            // Close both pipes so fwprep can clean up a partial staging tree on EOF.
            try { p.getOutputStream().close(); } catch (IOException ignored) { }
            try { p.getInputStream().close(); } catch (IOException ignored) { }
        }
        int status = p.waitFor();
        if (status != 0) {
            try (BufferedReader r = new BufferedReader(new FileReader(errors))) {
                String why = r.readLine();
                if (why != null && (failure == null || why.startsWith("wrong password")))
                    throw new IOException(why);
            }
            if (failure == null) throw new IOException("fwprep " + status);
        }
        if (failure != null) throw failure;
    }

    private static final class DocumentReadFailure extends IOException {
        DocumentReadFailure(IOException cause) { super(cause.getMessage(), cause); }
    }

    private void copy(InputStream in, OutputStream out) throws IOException {
        if (in == null || out == null) throw new IOException("Document unavailable");
        byte[] buf = new byte[262144];
        long total = 0;
        while (true) {
            int n;
            try { n = in.read(buf); }
            catch (IOException e) { throw new DocumentReadFailure(e); }
            if (n == -1) break;
            out.write(buf, 0, n);
            total += n;
            long now = android.os.SystemClock.elapsedRealtime();
            if (now - last > 500) {
                last = now;
                String s = getString(R.string.backup_wait) + "\n" + Setup.bytes(total);
                runOnUiThread(() -> progress.setText(s));
            }
        }
    }
}
