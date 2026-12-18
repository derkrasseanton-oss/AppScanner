# App-Scanner für Android

Eine einfache Sicherheits-App, die alle installierten Apps prüft:

1. **Riskante Berechtigungen**: SMS, über anderen Apps anzeigen, Geräteadministrator, Standort im Hintergrund usw. (gewichtet)
2. **Bedienungshilfe-Dienste**: werden von Banking-Trojanern häufig missbraucht
3. **Installationsquelle**: Apps, die nicht aus Play Store, Galaxy Store, AppGallery oder F-Droid stammen
4. **Hash-Abgleich**: Der SHA-256 jeder APK wird mit `app/src/main/assets/blocklist.txt` verglichen

Die Apps werden nach Risiko sortiert. Wenn du auf eine App tippst, öffnen sich ihre Systemeinstellungen, dort kannst du sie deinstallieren.

## Bauen

1. Installiere Android Studio und öffne den Ordner `AppScanner`.
2. Lass Gradle synchronisieren.
3. Verbinde dein Handy (USB-Debugging an) und drück auf ▶ Run.
   Oder: *Build → Build App Bundle(s) / APK(s) → Build APK(s)* und installiere die APK.

## Blockliste füllen

Am Anfang ist die Blockliste leer. Aktuelle SHA-256-Hashes von Android-Schadsoftware bekommst du z. B. bei MalwareBazaar (bazaar.abuse.ch, nach `file_type:apk` filtern). Füge einen Hash pro Zeile in `blocklist.txt` ein und bau die App neu.

## Grenzen

Das ist ein **Risiko-Check, kein vollwertiger Virenscanner**. Eine hohe Punktzahl bedeutet nicht automatisch, dass die App Schadsoftware ist: WhatsApp braucht zum Beispiel Kamera, Mikrofon und Kontakte. Der Hash-Abgleich findet nur Dateien, die exakt einer bekannten Probe entsprechen. Für echten Schutz lass Google Play Protect aktiviert.
