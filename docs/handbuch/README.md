# Handbuch checkmk-opnsense-agent: Regeln für Autoren

Das Handbuch entsteht hier im Repo und erscheint öffentlich, ohne Login, auf https://man.bashclub.org/checkmk-opnsense-agent/
(Workflow `man`, siehe Veröffentlichen). Die alten Adressen auf docs.bashclub.org leiten dorthin weiter.

Jeder Push auf `main` liefert das Handbuch aus (`.forgejo/workflows/man.yml`). Weil `main` nur Releases bekommt,
zeigt man.bashclub.org immer den Stand des aktuellen Releases; `testing` ändert das Handbuch, ohne es zu
veröffentlichen. `tests/handbuch.sh` prüft das Handbuch in jeder CI: jede Option und jeder Check steht in der Referenz,
jeder Artikel hat einen Kopf mit Titel und Links auf vorhandene Dateien (`docs/handbuch/check.py`).

**Git ist die Quelle.** Jede Seite endet mit einem Link auf ihre Datei hier.

## Aufbau
- Ein Ordner je Bereich (`01-einrichtung`, `02-referenz`, …), die Nummer bestimmt die Reihenfolge.
- `_index.md` im Ordner ist die Seite des Bereichs, die Artikel des Ordners hängen darunter.
- Artikel heißen `NN-name.md`, die Nummer bestimmt die Reihenfolge im Bereich.
- `_collection.md` ist die Startseite des Handbuchs mit der Liste der Bereiche.

Jede Datei beginnt mit einem Kopf:
```
---
title: Installation
audience: Admin
---
```
- `title`: Titel der Seite. Der Text beginnt ohne Überschrift erster Ebene (`#`), die Seite zeigt den Titel selbst.
- `audience`: `Anwender`, `Admin` oder `Anwender, Admin`.

## Versionen
Das Handbuch beschreibt den Agent ab 1.2.17. Funktionen und Fixes ab 1.2.17 nennen ihre Version („ab 1.2.18“).
Geändertes Verhalten steht in einer Hinweisbox mit altem und neuem Verhalten:
```
:::info
**Geändert in 1.2.18:** Bis 1.2.17 … Ab 1.2.18 …
:::
```

## Befehle
- Copy & Paste-fest: Befehle laufen so, wie sie dastehen, auf der OPNsense-Shell (`sh` bzw. `csh` als root). Wo der
  Admin einen Wert wählen muss, steht er als Variable in der ersten Zeile des Blocks.
- Codeblöcke mit Sprache, ein Befehl pro Zeile, Ausgaben getrennt davon.
- Befehle werden vor dem Veröffentlichen auf der Test-VM ausgeführt.

## Sprache und Stil
- Deutsch zuerst; eine englische Fassung folgt, wenn die deutschen Artikel stehen.
- Kurze Sätze, Programme, Optionen, Dateien und Service-Namen in `Code`.
- Auf andere Artikel relativ verlinken: `[Konfiguration](../02-referenz/01-konfiguration.md)`.

## Pflege
- Ein neuer Check, eine neue Option oder ein geänderter Zustand ändert die Referenz
  ([Services](02-referenz/02-services.md), [Konfiguration](02-referenz/01-konfiguration.md)) im selben Commit.
- Ein behobener Fehler aus [Bekannte Probleme](03-fehlerbehebung/02-bekannte-probleme.md) wird dort entfernt und,
  wenn sich der Betrieb ändert, mit Versionsvermerk beschrieben.

## Veröffentlichen
Das Handbuch erscheint auf `https://man.bashclub.org/checkmk-opnsense-agent/` (Workflow `.forgejo/workflows/man.yml`, Baustein `man`
aus `bashclub/ci-tools`, MkDocs + Material). Jeder PR baut und prüft es (`mkdocs build --strict`: Links und Anker;
CSP) und legt die Seite als Artefakt `man-checkmk-opnsense-agent` am Lauf ab. Jeder Push auf `main` liefert sie aus, ein manueller
Start des Workflows rollt neu aus. Neue, verschobene oder umbenannte Artikel brauchen nichts weiter: Navigation,
„Weiter“-Links, Ko-fi-Block und der Hinweis auf die Quelle entstehen beim Bauen.

Die Adressen lassen die Nummern weg (`01-bereich/02-artikel.md` → `/checkmk-opnsense-agent/bereich/artikel/`). Wer einen Artikel
umbenennt oder verschiebt, ändert seine Adresse: Links von außen auf die alte Adresse gehen dann ins Leere. Die alten
Adressen auf docs.bashclub.org (Outline, abgeschaltet) leitet der Webserver weiter.

Die Bilder des Ko-fi-Blocks (`kofi-block.png`, `kofi-button.png`, englisch `kofi-button-en.png` für die README)
zeichnet `kofi-button.py` im Stil des Ko-fi-Widgets, mit Text, Farbe und Frage als Argumenten.

Lokal prüfen:
```bash
tests/handbuch.sh
docs/handbuch/check.py list
```
