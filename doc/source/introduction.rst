Einführung
==========

sdv-org-cert ist experimentell und für den Testbetrieb gedacht. Das Projekt
richtet sich an kleine Organisationen, in denen ein Administrator die
SSH-Zielsysteme betreut und die Anwender mit einem Terminal arbeiten.

Auf dem Rechner des Anwenders liegen zwei Schlüsselpaare. Mit dem langlebigen
Signierschlüssel authentifiziert der Client seinen Antrag. Der Antrag enthält
den öffentlichen SSH-Schlüssel, mit dem sich der Anwender später am Zielhost
anmelden möchte. Der Client überträgt den signierten Antrag über TLS.

Der Server prüft die Signatur und die Berechtigung für den angeforderten
Principal. Bei Erfolg signiert er den öffentlichen SSH-Schlüssel mit seiner
SSH-CA. Der Client speichert das Zertifikat neben dem zugehörigen Schlüssel.

Im Python-Paket enthält ``common`` das gemeinsame Protokoll,
``client`` stellt Anträge und ``server`` prüft und signiert sie.
Unter ``tools`` liegen die Werkzeuge für das Provisioning und dessen Rückbau.
