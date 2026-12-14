// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/** What Settings offers as 120 Hz: a mode of the screen near it, under the system's peak. */
public class RefreshRateTest {
    private static void expect(float want, float peak, float... rates) {
        float got = RefreshRates.near120(rates, peak);
        if (got != want)
            throw new AssertionError(java.util.Arrays.toString(rates) + " under " + peak + " Hz: "
                    + got + ", want " + want);
    }

    private static void expectGuest(int want, float advertised) {
        int got = RefreshRates.guestHz(advertised);
        if (got != want)
            throw new AssertionError(advertised + " Hz advertised: guest " + got + ", want " + want);
    }

    public static void main(String[] args) {
        // A screen of 60 and 144 Hz has no 120 Hz mode: 120 Hz would cap the guest at a rate no
        // mode of the screen runs at.
        expect(0, 0, 60, 144);
        expect(0, 0, 60, 90);
        // Panels that refresh at 119.88 Hz are offered as 120 Hz, and the window asks Android
        // for 119.88 Hz itself; but ikernel's `--refresh` is an integer, so the guest beats at
        // the nearest whole Hz: 120 a second, not 119.88.
        expect(119.88f, 0, 60, 119.88f, 144);
        expect(120, 0, 60, 120);
        // A mode below 120 Hz is the one offered, and the one the window is asked for: the mode
        // search would take 144 Hz for a request of 120.
        expect(118, 0, 60, 118, 144);
        // The system's peak holds the screen's rate down.
        expect(0, 60, 60, 120);
        expect(120, 120, 60, 120);
        // The mode nearest 120 Hz wins.
        expect(120, 0, 60, 118, 120, 122);
        // The guest/window distinction: the advertised rate stays fractional for the window,
        // the guest's whole-Hz beat is its rounding, and no mode means no beat.
        expectGuest(120, RefreshRates.near120(new float[]{60, 119.88f, 144}, 0));
        expectGuest(118, 118f);
        expectGuest(119, 119.4f);
        expectGuest(0, 0);
        System.out.println("RefreshRateTest: ok");
    }
}
