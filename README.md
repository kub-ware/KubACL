# KubACL

KubACL zeigt die NTFS-Berechtigungen eines Startordners und seiner Unterordner in einer Windows-Oberfläche an. Die Anwendung liest Berechtigungen und verändert sie nicht.

## Bedienung

1. `KubACL.exe` starten. Die eigenständige Windows-x64-Version benötigt keine separate .NET-Installation.
2. **Ordner wählen…** anklicken oder einen lokalen Pfad, ein Netzlaufwerk oder einen UNC-Pfad eingeben und **Analysieren** wählen.
3. Im Ordnerbaum einen Ordner auswählen. Die Tabelle zeigt den Besitzer sowie erlaubende und verweigernde Einträge mit ihren Rechten, ihrem Ursprung und ihrem Geltungsbereich. Ein Tooltip zeigt die SID des Kontos oder die einzelnen Rechte.
4. **Benutzer oder Gruppe…** öffnet die Windows-Objektauswahl. Dort lassen sich erreichbare AD-Domänen und lokale Konten auswählen. Während der Filterung zeigt die Statusleiste unten links den Fortschritt im Format **Ordner 456 von 8900** an. **Zurücksetzen** öffnet wieder die vollständige Ordneransicht.

Der Schalter oben rechts wechselt zwischen **Hell** und **Dunkel**. KubACL merkt sich die Auswahl. Ohne gespeicherte Auswahl übernimmt das Programm beim Start das Windows-Farbschema. Die Windows-Dialoge zur Ordner-, Datei- und Kontenauswahl folgen der Windows-Darstellung.

## Export

Unter **Exportieren…** den markierten Ordner oder den Startordner als Bereich auswählen. Unterordner sind jeweils enthalten. Im Speicherdialog **CSV** oder **HTML** wählen.

Bei aktivem Kontofilter enthält der Export die passenden Ordner und den ermittelten NTFS-Zugriff für das ausgewählte Konto. Ohne Filter wird jeder Berechtigungseintrag der erfassten Ordner ausgegeben. Beide Formate zeigen zusammengefasste Rechte. Abweichende Kombinationen erscheinen als **Spezielle Berechtigungen**. Die CSV verwendet UTF-8 mit BOM und Semikolon als Trennzeichen. Im HTML-Bericht lässt sich jeder Ordner samt Berechtigungen und sichtbaren Unterordnern im Browser auf- und zuklappen. Überspringt der Kontofilter einen Zwischenordner, zeigt der Baum den entsprechenden relativen Pfad am Treffer an.

Mit **Alle aufklappen** und **Alle zuklappen** lässt sich der angezeigte Ordnerbaum gesammelt öffnen und schließen. Das Suchfeld filtert nach Ordnerpfad, Konto, SID und Berechtigungen. Übergeordnete Ordner bleiben zur Orientierung sichtbar. Beim Leeren des Suchfelds wird die Ansicht vor der Suche wiederhergestellt.

Der HTML-Bericht übernimmt beim Öffnen die helle oder dunkle Systemeinstellung. Über **Dunkelmodus** oben rechts lässt sich die Darstellung umschalten.

## Bedeutung des Filters

- Für einen **Benutzer** prüft Windows die NTFS-DACL mit dem Benutzerkonto und den ermittelten Gruppenmitgliedschaften. Beim aktuell angemeldeten Benutzer auf einem lokalen Laufwerk verwendet KubACL das Prozess-Token.
- Für eine **Gruppe** prüft KubACL die ausgewählte Gruppen-SID, einschließlich expliziter und geerbter Einträge für diese SID. Die zusätzlichen Rechte und Gruppenmitgliedschaften einzelner Mitglieder sowie übergeordnete Gruppen fließen bei der Gruppenauswahl nicht ein.
- Ein Ordner erscheint, sobald die Prüfung mindestens ein NTFS-Recht außer **Synchronisieren** ergibt. Auch reine Verwaltungsrechte wie **Berechtigungen lesen** zählen. Geprüft wird jeder Ordner einzeln, sodass Treffer unterhalb eines ausgeblendeten Ordners sichtbar bleiben. Die Trefferliste zeigt dazu relative Pfade.

Auf Netzlaufwerken wertet KubACL die DACLs des Dateiservers mit den Gruppenmitgliedschaften aus, die Windows auf dem ausführenden Rechner für das gewählte Konto ermittelt. Ausschließlich auf dem Dateiserver verfügbare Gruppenmitgliedschaften liegen außerhalb dieser Prüfung. [Microsoft-Dokumentation zum effektiven Zugriff auf Remoteressourcen](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/access-checks-windows-apis-return-incorrect-results)

Bei DFS einen direkten Pfad zum tatsächlichen Dateiserver verwenden. Die Prüfung umfasst die NTFS-DACL. SMB-Freigaberechte, zentrale Zugriffsrichtlinien und der Zugriff über den gesamten Ordnerpfad liegen außerhalb der Auswertung.

Unter **Hinweise** stehen übersprungene Reparse Points, nicht lesbare Ordner und DACLs, deren bedingte oder objektspezifische Einträge der Filter nicht bewerten kann. KubACL liest mit den Rechten des Kontos, das die Anwendung startet.

## Aus dem Quellcode starten

Voraussetzung ist das .NET 10 SDK unter Windows.

```powershell
dotnet run
```

Die eigenständige x64-EXE lässt sich wie folgt erzeugen. Sie liegt danach unter `bin/Release/net10.0-windows/win-x64/publish/`.

```powershell
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none
```

## Programmicon

`assets/KubACL.png` ist die mit ImageGen erstellte Vorlage für die Oberfläche. `assets/KubACL.ico` enthält die Größen für das Fenster und das in der EXE eingebettete Windows-Symbol.

### ImageGen-Prompt

> Use case: logo-brand. Asset type: square Windows desktop application icon for KubACL, a companion to KubDHCP. Image 1 is the style and brand reference. Match its visual style closely: rounded deep-navy square tile with a thin cobalt bevel, bright cyan and electric-blue isometric cube, crisp geometric planes, luminous turquoise edge highlights, and restrained neon-lime accent. Keep the large unmistakable capital K forming the right-hand face of the cube, and the cyan top plane. On the left blue face put one prominent, clear folder tab and a closed padlock integrated on the folder, with a small bright lime check mark as a secondary permission cue. Replace the reference's server, ID cards, and directional arrows with these folder-permission symbols. Make the folder and lock high contrast, very simple and recognizable at taskbar scale. Center the tile with a small even margin. Isolated front-facing tile, no scene, no caption, no words, no extra letters besides the K. True transparent alpha outside the rounded navy tile.
