# Called or looked up by name from crates/android.
-keep class io.github.fsadannn.oxiwg.Engine { *; }
-keep interface io.github.fsadannn.oxiwg.EngineHost { *; }
-keepclassmembers class * implements io.github.fsadannn.oxiwg.EngineHost {
    boolean protect(int);
    java.lang.String resolve(java.lang.String);
    void stateChanged(java.lang.String);
}
