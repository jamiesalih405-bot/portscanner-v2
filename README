
# Portscanner v2.0 - Dokumentation
Det är ett program skrivet i Python som hjälper dig att hitta öppna portar på en dator eller flera datorer i ett nätverk. 
Det kan också ta reda på vilka tjänster som körs på dessa portar.


#Funktioner
Skanningsalternativ

Enskild port: Snabb kontroll av specifika portar

Portintervall (Standard): Sekventiell skanning med visuell progressindikator

Portintervall (Snabb): Parallell skanning med trådar för ökad hastighet

Flera värdar: skanning av flera målvärdar Samtidig  

# Användargränssnitt
Färgkodad utdata med Colorama för bättre läsbarhet

Blinkande progressbar med realtidsstatistik

Interaktiv meny med enkel navigering

Säkerhetsvarning före varje användning

# Avancerade Funktioner
Tjänstidentifiering via banner grabbing

Automatisk tjänstdetektering för vanliga portar

Realtidsstatistik (portar/sekund, återstående tid)

Resultatexport till både textfiler och CSV-format

Historik för senaste skanningar

#Installation
Förutsättningar
bash
# Installera nödvändiga bibliotek
pip install colorama
Körning
bash
# Interaktivt läge
python3 portscanner.py

# Kommandoradsläge
python3 portscanner.py scanme.nmap.org
python3 portscanner.py example.com -s 20 -e 100 -t 2.0 -f
# Användning
Huvudmeny Alternativ
Enskild port - Snabbkontroll av specifika portar

Portintervall (standard) - Grundläggande skanning med progressvisning

Portintervall (snabb) - Höghastighetsskanning med trådar

Flera värdar - Skanna flera mål samtidigt och här kan man också välja med snabb eller standard skanning.

Kör tester - Verifiera verktygets funktionalitet

Visa senaste resultat - Åtkomst till historiska data

Rensa skärmen - Töm terminalfönstret

Avsluta - Stäng programmet

# Kommandoradsargument
bash
python3 portscanner.py [VÄRD] [FLAGGOR]

Flaggor:
  -s, --start START    Startport (standard: 20)
  -e, --end END        Slutport (standard: 100)  
  -t, --timeout TIMEOUT Timeout i sekunder (standard: 1.0)
  -f, --fast           Aktivera snabb skanning med trådar
Exempel på användning
bash
# Grundläggande skanning
python3 portscanner.py scanme.nmap.org

# Avancerad skanning med anpassade inställningar
python3 portscanner.py google.com -s 1 -e 1000 -t 0.5 -f

# Interaktivt läge för flera värdar
Välj alternativ 4 och ange: google.com,github.com,192.168.1.1
# Teknisk Information
Stödda Protokoll och Tjänster
Portscannern identifierar automatiskt följande tjänster:

Port	Tjänst	Beskrivning
21	FTP	File Transfer Protocol
22	SSH	Secure Shell
23	Telnet	Telnet Protocol
25	SMTP	Simple Mail Transfer Protocol
53	DNS	Domain Name System
80	HTTP	Hypertext Transfer Protocol
110	POP3	Post Office Protocol v3
143	IMAP	Internet Message Access Protocol
443	HTTPS	HTTP Secure
993	IMAPS	IMAP over SSL
995	POP3S	POP3 over SSL
8080	HTTP-Alt	Alternativ HTTP-port
# Banner Grabbing
Verktyget försöker extrahera information från tjänster genom att:

Skicka protokoll-specifika kommandon

Analysera svar för tjänstidentifiering

Visa relevant banner-information

# Progress Visualisering
Blinkande progressbar med färgförlopp:

 Gul (0-25%) - Skanning påbörjad
 
 Blå (25-50%) - Skanning pågår

 Röd (50-75%) - Skanning nära slutförande

 Grön (75-100%) - Skanning slutförd

# Realtidsstatistik visar:

Portar per sekund

Beräknad återstående tid

Aktuell port som skannas

# Datahantering
Exportformat
Textfil (.txt)
text
Portskanningsresultat
=====================
Datum: 2024-01-15 14:30:25
Målvärd: scanme.nmap.org

Port 22: SSH (SSH-2.0-OpenSSH_8.2p1)
Port 80: HTTP (HTTP/1.1 200 OK)
Port 9929: Unknown (Custom banner text)

Sammanfattning: 3 öppna portar
CSV-fil (.csv)
csv
Datum,Värd,Port,Tjänst,Status
2024-01-15 14:30:25,scanme.nmap.org,22,SSH (SSH-2.0-OpenSSH_8.2p1),ÖPPEN
2024-01-15 14:30:25,scanme.nmap.org,80,HTTP (HTTP/1.1 200 OK),ÖPPEN
Filnamnskonvention
Filer sparas automatiskt med formatet:

portscan_[VÄRD]_[TIDSTÄMPEL].txt

portscan_multiple_hosts_[TIDSTÄMPEL].csv

# Säkerhetsvarning
VIKTIGT: Använd endast detta verktyg på:

Dina egna system

System du har explicit tillstånd att testa

Nätverk där du har juridisk rätt att utföra skanning

Olaglig användning kan:

Bryta mot lokala lagar och föreskrifter

Ledda till juridiska påföljder

Orsaka avbrott i nätverkstjänster

# Testfunktion
Verktyget inkluderar inbyggda tester för att verifiera:

Grundläggande anslutningsfunktionalitet

Tjänstidentifiering

Felhantering för ogiltiga värdar

Timeout-hantering

Kör tester via huvudmenyn (alternativ 5) för att säkerställa korrekt funktion.

# Felsökning
Vanliga Problem
"Kan inte hitta värd"

Kontrollera nätverksanslutning

Verifiera värdnamnets stavning

Testa med IP-adress istället för värdnamn

Långsamma skanningar

Justera timeout-värde (-t flagga)

Använd snabb-läge (-f flagga)

Kontrollera nätverkslatens

# Encoding-fel

Programmet använder UTF-8 som standard

Automatisk hantering av internationella tecken

Prestandaoptimering
Timeout: Lägre värden = snabbare, högre risk för falska negativ

Trådantal: Standard 50 trådar, justerbar i koden

Portintervall: Begränsa till relevanta portar för snabbare resultat.