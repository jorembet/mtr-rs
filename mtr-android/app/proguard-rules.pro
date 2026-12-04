# Keep JNI bridge class and all native methods intact for libmtr_core.so
-keep class com.mtrrs.app.MtrBridge {
    *;
}
