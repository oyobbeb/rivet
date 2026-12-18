package io.github.oyobbeb.rivet;

public final class Rivet {
    static { System.loadLibrary("rivet_jni"); }

    private Rivet() {}

    public static native boolean verify(byte[] data, byte[] publicKey, byte[] signature);
}
