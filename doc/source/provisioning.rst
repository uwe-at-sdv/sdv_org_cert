Provisioning
============

Skript vorbereiten
------------------

Der Administrator legt die drei Konfigurationsdateien unter
``/etc/sdv/org/cert/`` ab. Auf dem Server erzeugt er das Provisioningskript::

   sdv_org_cert_gen_provisioning_script --config /etc/sdv/org/cert/config.toml

Der Generator schreibt die Datei an den unter ``path_to_provisioning_script``
angegebenen Ort. Das Zielverzeichnis muss existieren. Das Skript enthält
öffentliche Konfigurationsdaten und das TLS-Root-Zertifikat und erhält den
Modus ``0644``. Der Administrator verteilt es über einen vertrauenswürdigen
Kanal. Mit ``path_to_client_instructions`` und
``path_to_client_instructions_keygen`` im Abschnitt ``[paths]`` kann er
eigene Hinweise für die Anwender hinterlegen.

Schlüssel registrieren und Zertifikat abrufen
---------------------------------------------

Bob führt das Skript in seinem lokalen Benutzerkonto aus::

   python3 setup-cert.py --account bob

Er folgt den Passphrase-Abfragen und schickt dem Administrator die am Ende
angezeigte öffentliche Schlüsseldatei mit der Endung
``_perm_sdv_org_cert.pub``. Der Administrator prüft die Zuordnung zu Bob
und trägt in ``path_to_allowed_signers`` auf einer Zeile den Accountnamen,
ein Leerzeichen und den vollständigen Inhalt dieser öffentlichen Datei ein.

Mit installiertem Client ruft Bob sein Zertifikat ab und verbindet sich
über den beim Provisioning eingerichteten Alias::

   sdv_org_cert_get_certificate --signer cert.example.org
   ssh bob@west
