# Keep Room database entities and serialization metadata used by the signed threat-feed importer.
-keepattributes *Annotation*,Signature
-keep class dz.mobileshield.database.entity.** { *; }
-keep class dz.mobileshield.threatintel.model.** { *; }

-keep class dz.mobileshield.app.PeriodicSecurityScanWorker { *; }
-keep class dz.mobileshield.network.vpn.NetworkGuardVpnService { *; }
-keep class **$$serializer { *; }
-keepclassmembers class ** { *** Companion; }
-keepclassmembers class ** { kotlinx.serialization.KSerializer serializer(...); }
