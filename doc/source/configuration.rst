Konfiguration
=============

config.toml
-----------

Der Signierdienst lauscht auf dem angegebenen Interface und Port. Für die
Clients ist er im Beispiel als ``cert.example.org`` erreichbar. Dieser Name
muss zum TLS-Serverzertifikat passen. Die Dateien unter ``x509/`` dienen der
TLS-Verbindung. Der separate Schlüssel ``ssh_user_ca`` signiert die
SSH-Zertifikate. Die Pfade im Beispiel setzen voraus, dass der Administrator
die Schlüssel und Zertifikate an diesen Orten bereitgestellt hat.

.. literalinclude:: ../examples/config.toml
   :language: toml

hosts.toml
----------

Die Hostliste liefert dem Provisioning die SSH-Verbindungsdaten. Der Alias
``west`` steht für den SSH-Server der westlichen Filiale.

.. literalinclude:: ../examples/hosts.toml
   :language: toml

profiles.toml
-------------

Ein *Principal* ist ein Name im SSH-Zertifikat. Der Account beim Signierdienst
bestimmt, wer ein Zertifikat für diesen Namen anfordern darf. Das Profil legt
Laufzeit und SSH-Optionen fest.

.. literalinclude:: ../examples/profiles.toml
   :language: toml

Ob ein Zertifikat die Anmeldung an einem bestimmten SSH-Konto erlaubt,
entscheidet der Zielhost. Er braucht den öffentlichen Schlüssel der SSH-CA
in der mit ``TrustedUserCAKeys`` konfigurierten Datei. Verwendet er
``AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u``, kann etwa für
das Zielkonto ``ops`` der Principal ``admin`` eingetragen werden. Alice
kann sich dann als ``ops`` anmelden. Für Bobs persönliches Zielkonto wird
nur ``bob`` eingetragen. Die Liste ``allowed_hosts`` steuert die erzeugten
Client-Einträge; sie bindet ein Zertifikat nicht an diese Hosts.
