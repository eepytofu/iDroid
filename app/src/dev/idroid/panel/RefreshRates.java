// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * The rate Settings offers as 120 Hz, chosen from the display's own modes. No Android here, so
 * that a test on this machine runs it (tests/android/RefreshRateTest.java).
 */
final class RefreshRates {
    /** How near 120 Hz a mode must be: panels of 119.88 Hz exist, 144 Hz ones are another rate. */
    static final float NEAR = 5f;

    /**
     * The rate near 120 Hz among `rates`, at most `peak` (0: the system's peak is not known) and
     * within NEAR of it; 0 where there is none. A screen of 60 and 144 Hz has none: offering
     * 120 there would cap the guest at a rate no mode of the screen runs at.
     */
    static float near120(float[] rates, float peak) {
        float best = 0;
        for (float hz : rates) {
            if (peak > 0 && hz > peak + 1) continue;
            if (Math.abs(hz - 120f) > NEAR) continue;
            if (best == 0 || Math.abs(hz - 120f) < Math.abs(best - 120f)) best = hz;
        }
        return best;
    }

    /**
     * The guest's beat for an advertised rate: the nearest whole Hz, 0 for none. ikernel's
     * `--refresh` takes an integer, so a fractional mode (119.88 Hz) beats at 120 a second in
     * the guest, while the window asks Android for the advertised rate itself. The guest never
     * beats at a fractional rate; the window never asks for the rounded one.
     */
    static int guestHz(float advertised) {
        return advertised > 0 ? Math.round(advertised) : 0;
    }

    private RefreshRates() {}
}
