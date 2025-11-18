#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Shebang line - talar om för systemet att köra detta skript med Python 3
"""
Portscanner Project
Students: Jamie
Date:
"""
# Importera nödvändiga bibliotek
import socket  # För nätverkskommunikation och portskanning
import sys     # För system-specifika parametrar och funktioner
import time    # För tidshantering och mätning
import threading  # För parallell skanning med trådar
import argparse   # För att hantera kommandoradsargument
from datetime import datetime  # För tidsstämpling
from colorama import init, Fore, Style  # För färgad text i terminalen
import csv  # För CSV-filhantering
import os

# Initiera colorama för färgad text i terminalen
init()

# Försök säkerställa att stdout körs i UTF-8 (Python 3.7+ stöd för reconfigure)
try:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    # Om det misslyckas - tyst ignorera, programmet fortsätter
    pass

# Blink-tid : 0.3s - hur ofta progressbaren ska blinka
BLINK_TIME = 0.3


class Portscanner:
    """Vår huvudklass för skannern"""

    def __init__(self):
        # Initiera instansvariabler
        self.version = "2.0"  # Programversion
        self.results = []     # Lista för att lagra skanningsresultat
        self.scan_start_time = None  # Tidpunkt när skanning startade
        self.blink_state = True  # Tillstånd för blinkande progressbar
        self.last_blink_time = 0  # Senaste tidpunkt för blink
        self.silent_mode = False  # Flagga för att stänga av progress bars
        self.last_scan_host = None  # Sista skannade värdnamnet

    def print_header(self):
        """Visar programmets titel"""
        if not self.silent_mode:  # Visa bara om inte i tyst läge
            print(f"{Fore.GREEN}Portscanner v{self.version}{Style.RESET_ALL}\n" + "=" * 20)

    def show_security_warning(self):
        """Visar säkerhetsvarning innan huvudmenyn"""
        print(f"\n{Fore.YELLOW}{'='*60}")
        print("SÄKERHETSVARNING")
        print(f"{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Detta verktyg skannar nätverk och kan:")
        print("• Upptäcka öppna portar på målvärdar")
        print("• Identifiera tjänster som körs")
        print("• Mäta svarstider (RTT)")
        print("\nAnvänd endast på datorer du har tillstånd att skanna!")
        print("Olaglig användning kan bryta mot lokala lagar." + Style.RESET_ALL)
        print(f"{Fore.YELLOW}{'='*60}{Style.RESET_ALL}")
        input(f"\n{Fore.GREEN}Tryck Enter för att gå videre till huvudmenyn...{Style.RESET_ALL}")
        print("\n")

    def scan_single_port(self, host, port, timeout=1.0):
        """Kollar om en port är öppen (enkelt)"""
        try:
            # Skapa en TCP socket
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)  # Sätt timeout för anslutning
            # Försök ansluta till porten (returnerar 0 vid framgång)
            result = s.connect_ex((host, port))
            s.close()  # Stäng socketen

            if result == 0:  # Porten är öppen
                service = self.identify_service(host, port, timeout)
                return "ÖPPEN", service
            else:  # Porten är stängd
                return "STÄNGD", f"Connection refused (kod {result})"
        except socket.timeout:  # Timeout vid anslutning
            return "TIMEOUT", "Värd svarar inte"
        except socket.gaierror:  # Ogiltigt värdnamn/IP
            return "DNS_ERROR", "Ogiltigt värdnamn/IP-adress"
        except Exception as e:  # Övriga fel
            return "ERROR", f"Nätverket är onåbart: {str(e)[:30]}"

    def identify_service(self, host, port, timeout=2.0):
        """Försöker tolka tjänst/banners på porten"""
        # Kända portar och deras tjänster
        services = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
            993: "IMAPS", 995: "POP3S", 8080: "HTTP-Alt"
        }
        base_service = services.get(port, "Unknown")  # Standardtjänst för porten

        try:
            # Skapa ny socket för banner grabbing
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((host, port))

            # Skicka protokoll-specifika kommandon för att få svar
            if port == 80:  # HTTP
                # För internationella värdnamn: försök IDNA (Punycode), fallback till utf-8 bytes
                try:
                    host_header = host.encode('idna')
                except Exception:
                    host_header = host.encode('utf-8', errors='ignore')
                s.send(b"GET / HTTP/1.1\r\nHost: " + host_header + b"\r\n\r\n")
            elif port == 22:  # SSH
                s.send(b"\r\n")
            elif port == 25:  # SMTP
                s.send(b"EHLO scanner\r\n")

            # Ta emot data (banner)
            data = s.recv(512)
            s.close()

            if data:  # Om vi fick svar
                # Dekoda med utf-8 och ignorera ofullbara tecken — säkert för olika banners
                banner = data.decode('utf-8', errors='ignore').strip()[:200]
                banner = banner.replace('\r', ' ').replace('\n', ' ')  # Rensa radbrytningar
                if 'SSH' in banner:  # SSH-tjänst
                    return f"SSH ({banner[:60]})"
                elif 'HTTP' in banner or 'Server:' in banner:  # HTTP-tjänst
                    return f"HTTP ({banner[:60]})"
                elif 'FTP' in banner:  # FTP-tjänst
                    return f"FTP ({banner[:60]})"
                elif banner:  # Annan tjänst med banner
                    return f"{base_service} ({banner[:60]})"
            return base_service  # Ingen banner, returnera bas-tjänst
        except Exception:
            return base_service

    def should_blink(self):
        """Kontrollerar om det är dags att blinka"""
        current_time = time.time()
        if current_time - self.last_blink_time >= BLINK_TIME:  # Kolla om blink-tid har passerat
            self.last_blink_time = current_time
            self.blink_state = not self.blink_state  # Växla blink-tillstånd
        return self.blink_state

    def create_progress_bar_str(self, completed, total, bar_length=60):
        """Bygger progressbar-sträng"""
        if total == 0:  # Undvik division med noll
            return "[" + "░" * bar_length + "] 0%"
        progress = completed / total  # Beräkna förlopp (0-1)
        filled_length = int(bar_length * progress)  # Beräkna fylld längd
        bar = '█' * filled_length + '░' * (bar_length - filled_length)  # Bygg bar-sträng
        percentage = int(progress * 100)  # Beräkna procent
        return f"[{bar}] {percentage}%"  # Returnera formaterad sträng

    def get_progress_color(self, progress):
        """Returnerar färg baserat på förlopp: Gul -> Blå -> Röd -> Grön"""
        if progress < 0.25:
            return Fore.YELLOW  # Gul: 0-25%
        elif progress < 0.5:
            return Fore.BLUE    # Blå: 25-50%
        elif progress < 0.75:
            return Fore.RED     # Röd: 50-75%
        else:
            return Fore.GREEN   # Grön: 75-100%

    def print_blinking_progress(self, completed, total, ports_per_sec, time_remaining, current_info=""):
        """Skriver en blinkande progressbar med kontinuerligt färgbyte"""
        progress_str = self.create_progress_bar_str(completed, total)  # Skapa progressbar
        progress = completed / total if total > 0 else 0  # Beräkna förlopp
        
        # Hämta färg baserat på förlopp
        base_color = self.get_progress_color(progress)
        
        # Blinka genom att byta mellan färgad och normal text
        if self.should_blink():
            color_code = base_color
        else:
            color_code = Fore.WHITE
        
        # Bygg utskriftsrad
        line = f"{color_code}{progress_str} | {ports_per_sec:.1f} portar/s | ~{time_remaining:.0f}s kvar | {current_info}{Style.RESET_ALL}"
        print(f"\r{line}", end='', flush=True)  # Skriv på samma rad (\r)

    def scan_port_range_silent(self, host, start_port, end_port, timeout=1.0):
        """
        Skannar portar UTEN progress bar (används för flera värdar)
        Returnerar bara resultat
        """
        try:
            socket.gethostbyname(host)  # Validera värdnamn
        except socket.gaierror:
            return []  # Returnera tom lista vid ogiltigt värdnamn

        results = []
        ports = list(range(start_port, end_port + 1))  # Skapa portlista

        for port in ports:  # Loopa genom alla portar
            status, info = self.scan_single_port(host, port, timeout)
            if status == "ÖPPEN":  # Spara bara öppna portar
                results.append((port, info))

        return results

    def threaded_scan_silent(self, host, ports, timeout=1.0):
        """
        Snabb skanning med trådar UTEN progress bar (används för flera värdar)
        Returnerar bara resultat
        """
        results = []
        threads = []
        max_threads = 50  # Max antal samtidiga trådar
        completed_ports = 0  # Räknare för slutförda portar
        total_ports = len(ports)
        lock = threading.Lock()  # Lås för trådsäkerhet

        def worker(port):
            nonlocal completed_ports
            status, info = self.scan_single_port(host, port, timeout)
            
            with lock:  # Synkronisera åtkomst till delad data
                if status == "ÖPPEN":
                    results.append((port, info))
                completed_ports += 1  # Öka räknare

        # Starta trådar
        for port in ports:
            if len(threads) >= max_threads:  # Vänta om för många trådar
                for t in threads:
                    t.join()  # Vänta på att trådar ska avslutas
                threads = []  # Rensa trådlista
            t = threading.Thread(target=worker, args=(port,))
            t.daemon = True  # Daemon-tråd (avslutas med huvudprogram)
            t.start()
            threads.append(t)

        # Vänta på alla trådar
        for t in threads:
            t.join()

        return results

    def scan_port_range(self, host, start_port, end_port, timeout=1.0):
        """
        Skannar portar med EN BLINKANDE progressbar som kontinuerligt byter färg
        """
        if not self.silent_mode:  # Visa info om inte tyst läge
            print(f"{Fore.CYAN}Skannar {host} (ports {start_port}-{end_port}){Style.RESET_ALL}")

        try:
            socket.gethostbyname(host)  # Validera värdnamn
        except socket.gaierror:
            print(f"{Fore.RED}Fel: Kan inte hitta värd {host}{Style.RESET_ALL}")
            return []

        # Förbered
        self.results = []
        ports = list(range(start_port, end_port + 1))
        total_ports = len(ports)
        self.scan_start_time = time.time()  # Starttid
        self.last_blink_time = time.time()
        self.blink_state = True
        completed = 0

        # Loopa över portar
        for port in ports:
            current_time = time.time()
            elapsed = current_time - self.scan_start_time
            ports_per_sec = completed / elapsed if elapsed > 0 else 0  # Portar per sekund
            time_remaining = (total_ports - completed) / ports_per_sec if ports_per_sec > 0 else 0  # Återstående tid

            # Visa blinkande progress med kontinuerlig färgförändring
            if not self.silent_mode:
                self.print_blinking_progress(completed, total_ports, ports_per_sec, time_remaining, f"Port {port}")

            # Skanna port
            status, info = self.scan_single_port(host, port, timeout)

            # Uppdatera completed
            completed += 1

            # Hantera resultat - skriv på ny rad för att inte förstöra progressbaren
            if status == "ÖPPEN":
                self.results.append((port, info))
                if not self.silent_mode:
                    # Flytta ner en rad, skriv resultatet, sedan återgå till progress
                    print(f"\n{Fore.GREEN}✓ Port {port}: ÖPPEN - {info}{Style.RESET_ALL}")

        # Slut: visa slutlig progress (sluta blinka)
        if not self.silent_mode:
            elapsed_time = time.time() - self.scan_start_time
            final_progress = self.create_progress_bar_str(total_ports, total_ports)
            ports_per_sec = total_ports / elapsed_time if elapsed_time > 0 else 0
            
            # Slutlig färg är alltid grön när klar
            final_color = Fore.GREEN
                
            print(f"\r{final_color}{final_progress} | {ports_per_sec:.1f} portar/s | 0s kvar | Slutförd{Style.RESET_ALL}")
            print(f"\n{Fore.GREEN}Skanning slutförd! {len(self.results)} öppna portar hittades på {elapsed_time:.1f} sekunder.{Style.RESET_ALL}")
        
        # Spara värdnamnet för senare användning
        self.last_scan_host = host
        return self.results

    def threaded_scan(self, host, ports, timeout=1.0):
        """
        Snabb skanning med trådar med EN BLINKANDE progressbar
        """
        if not self.silent_mode:  # Visa info om inte tyst läge
            print(f"{Fore.CYAN}Mål: {host}{Style.RESET_ALL}")
            print(f"{Fore.CYAN}Portar: {len(ports)} portar{Style.RESET_ALL}")
            print(f"{Fore.CYAN}Timeout: {timeout} sekund{Style.RESET_ALL}")
            print(f"{Fore.CYAN}Läge: Snabb (threading){Style.RESET_ALL}\n")

        self.results = []
        threads = []
        max_threads = 50
        self.scan_start_time = time.time()
        self.last_blink_time = time.time()
        self.blink_state = True
        completed_ports = 0
        total_ports = len(ports)
        lock = threading.Lock()  # Lås för trådsäkerhet

        def worker(port):
            nonlocal completed_ports
            status, info = self.scan_single_port(host, port, timeout)
            
            with lock:  # Synkronisera åtkomst
                if status == "ÖPPEN":
                    self.results.append((port, info))
                    # Skriv öppna portar på ny rad
                    if not self.silent_mode:
                        print(f"\n{Fore.GREEN}✓ Port {port}: ÖPPEN - {info}{Style.RESET_ALL}")
                
                completed_ports += 1  # Öka räknare

        # Starta trådar
        if not self.silent_mode:
            print(f"{Fore.CYAN}Startar snabb skanning...{Style.RESET_ALL}")
        for port in ports:
            if len(threads) >= max_threads:  # Vänta om för många trådar
                for t in threads:
                    t.join()
                threads = []
            t = threading.Thread(target=worker, args=(port,))
            t.daemon = True
            t.start()
            threads.append(t)

        # Uppdatera progressbar medan trådar jobbar
        while completed_ports < total_ports:
            current_time = time.time()
            elapsed = current_time - self.scan_start_time
            ports_per_sec = completed_ports / elapsed if elapsed > 0 else 0
            time_remaining = (total_ports - completed_ports) / ports_per_sec if ports_per_sec > 0 else 0
            
            if not self.silent_mode:
                self.print_blinking_progress(completed_ports, total_ports, ports_per_sec, time_remaining, 
                                           f"{completed_ports}/{total_ports}")
            time.sleep(0.1)  # Liten paus för att inte överbelasta CPU

        # Vänta på alla trådar
        for t in threads:
            t.join()

        # Slutstatistik
        if not self.silent_mode:
            elapsed = time.time() - self.scan_start_time
            final_progress = self.create_progress_bar_str(total_ports, total_ports)
            ports_per_sec = total_ports / elapsed if elapsed > 0 else 0
            
            final_color = Fore.GREEN
            print(f"\r{final_color}{final_progress} | {ports_per_sec:.1f} portar/s | 0s kvar | Slutförd{Style.RESET_ALL}")
            print(f"\n{Fore.GREEN}Snabb skanning slutförd! {len(self.results)} öppna portar hittades på {elapsed:.1f} sekunder.{Style.RESET_ALL}")
        
        # Spara värdnamnet för senare användning
        self.last_scan_host = host
        return self.results

    def scan_multiple_hosts(self):
        """Skannar flera värdar med samma portintervall med EN progress bar"""
        print(f"{Fore.MAGENTA}Skanna flera värdar{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Ange värdar separerade med kommatecken{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Exempel: google.com,github.com,192.168.1.1{Style.RESET_ALL}")
        
        hosts_input = input(f"{Fore.CYAN}Ange värdar: {Style.RESET_ALL}").strip()
        if not hosts_input:  # Kolla om input är tom
            print(f"{Fore.RED}Inga värdar angivna!{Style.RESET_ALL}")
            return
        
        hosts = [host.strip() for host in hosts_input.split(',')]  # Dela upp vid kommatecken
        
        # Ta bort tomma strängar och dubbletter
        hosts = list(set([h for h in hosts if h]))
        
        if not hosts:  # Kolla om några giltiga värdar finns kvar
            print(f"{Fore.RED}Inga giltiga värdar angivna!{Style.RESET_ALL}")
            return
        
        # Välj portintervall
        try:
            start_port = int(input(f"{Fore.CYAN}Startport [20]: {Style.RESET_ALL}") or "20")
            end_port = int(input(f"{Fore.CYAN}Slutport [100]: {Style.RESET_ALL}") or "100")
        except ValueError:
            print(f"{Fore.RED}Ogiltigt portnummer!{Style.RESET_ALL}")
            return
        
        # Välj timeout
        timeout_input = input(f"{Fore.CYAN}Timeout i sekunder [1.0]: {Style.RESET_ALL}").strip()
        try:
            timeout = float(timeout_input) if timeout_input else 1.0
        except ValueError:
            timeout = 1.0
        
        # Välj skanningsläge
        print(f"\n{Fore.CYAN}Välj skanningsläge:{Style.RESET_ALL}")
        print(f"{Fore.BLUE}1. {Style.NORMAL}Standard (sekventiell)")
        print(f"{Fore.BLUE}2. {Style.NORMAL}Snabb (med trådar)")
        mode_choice = input(f"{Fore.CYAN}Välj läge (1-2) [1]: {Style.RESET_ALL}").strip() or "1"
        
        print(f"\n{Fore.MAGENTA}Startar skanning av {len(hosts)} värdar...{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Portintervall: {start_port}-{end_port}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Timeout: {timeout}s{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Läge: {'Snabb' if mode_choice == '2' else 'Standard'}{Style.RESET_ALL}\n")
        
        all_results = {}  # Dictionary för att lagra alla resultat
        total_start_time = time.time()  # Starttid för hela processen
        
        # Sätt silent mode för att undvika dubbletter av progress bars
        original_silent_mode = self.silent_mode
        self.silent_mode = True
        
        # Beräkna totalt antal portar för progress bar
        total_ports_per_host = end_port - start_port + 1
        total_scans = len(hosts) * total_ports_per_host  # Totalt antal skanningar
        completed_scans = 0  # Räknare för slutförda skanningar
        
        # Initiera progress bar för flera värdar
        self.scan_start_time = total_start_time
        self.last_blink_time = time.time()
        self.blink_state = True
        
        for i, host in enumerate(hosts, 1):  # Loopa genom värdar med index
            current_host_info = f"Värd {i}/{len(hosts)}: {host}"
            
            try:
                # Validera värdnamn
                socket.gethostbyname(host)
                
                ports = list(range(start_port, end_port + 1))
                
                if mode_choice == "2":
                    # Snabb skanning med trådar (tyst)
                    host_results = self.threaded_scan_silent(host, ports, timeout)
                else:
                    # Standard sekventiell skanning (tyst)
                    host_results = self.scan_port_range_silent(host, start_port, end_port, timeout)
                
                # Spara resultat för denna värd
                all_results[host] = host_results
                
                # Visa öppna portar direkt
                if host_results:
                    print(f"\n{Fore.GREEN}✓ {host} - {len(host_results)} öppna portar:{Style.RESET_ALL}")
                    for port, service in sorted(host_results):
                        print(f"  {Fore.GREEN}Port {port}: {service}{Style.RESET_ALL}")
                else:
                    print(f"\n{Fore.YELLOW}○ {host} - Inga öppna portar{Style.RESET_ALL}")
                
            except socket.gaierror:  # Ogiltigt värdnamn
                print(f"\n{Fore.RED}✗ {host} - Kan inte hitta värd{Style.RESET_ALL}")
                all_results[host] = []
            except Exception as e:  # Övriga fel
                print(f"\n{Fore.RED}✗ {host} - Fel: {e}{Style.RESET_ALL}")
                all_results[host] = []
            
            # Uppdatera progress
            completed_scans += total_ports_per_host  # Öka räknare
            current_time = time.time()
            elapsed = current_time - total_start_time
            scans_per_sec = completed_scans / elapsed if elapsed > 0 else 0
            time_remaining = (total_scans - completed_scans) / scans_per_sec if scans_per_sec > 0 else 0
            
            self.print_blinking_progress(
                completed_scans, total_scans, scans_per_sec, time_remaining, 
                current_host_info
            )
        
        # Återställ silent mode
        self.silent_mode = original_silent_mode
        
        # Visa slutlig progress
        total_time = time.time() - total_start_time
        final_progress = self.create_progress_bar_str(total_scans, total_scans)
        scans_per_sec = total_scans / total_time if total_time > 0 else 0
        
        print(f"\r{Fore.GREEN}{final_progress} | {scans_per_sec:.1f} skanningar/s | 0s kvar | Slutförd{Style.RESET_ALL}")
        
        # Visa sammanfattning
        self.show_multiple_hosts_summary(all_results, total_time)
        
        # Fråga om användaren vill spara resultat
        save_choice = input(f"\n{Fore.CYAN}Spara resultat? (j/N): {Style.RESET_ALL}").strip().lower()
        if save_choice == 'j':
            self.save_results_interactive(all_results, "multiple_hosts")
        
        return all_results

    def show_multiple_hosts_summary(self, all_results, total_time):
        """Visar sammanfattning för flera värdar"""
        print(f"\n{Fore.MAGENTA}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.MAGENTA}SAMMANFATTNING - Skannade {len(all_results)} värdar{Style.RESET_ALL}")
        print(f"{Fore.MAGENTA}{'='*60}{Style.RESET_ALL}")
        
        total_open_ports = 0
        hosts_with_open_ports = 0
        
        for host, results in all_results.items():
            open_ports_count = len(results)
            total_open_ports += open_ports_count
            
            status_color = Fore.GREEN if open_ports_count > 0 else Fore.RED
            status_text = f"{open_ports_count} öppna portar" if open_ports_count > 0 else "Inga öppna portar"
            
            print(f"{Fore.CYAN}{host:<30} {status_color}{status_text}{Style.RESET_ALL}")
            
            if open_ports_count > 0:
                hosts_with_open_ports += 1
        
        print(f"\n{Fore.CYAN}Sammanfattning:{Style.RESET_ALL}")
        print(f"{Fore.CYAN}• Totalt skannade värdar: {len(all_results)}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}• Värdar med öppna portar: {hosts_with_open_ports}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}• Totalt öppna portar: {total_open_ports}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}• Total skanningstid: {total_time:.1f} sekunder{Style.RESET_ALL}")
        print(f"{Fore.MAGENTA}{'='*60}{Style.RESET_ALL}")

    def show_results(self, host):
        """Visar slutresultaten snyggt"""
        scan_duration = time.time() - self.scan_start_time if self.scan_start_time else 0
        print(f"\n{Fore.MAGENTA}Resultat:\n{'-' * 9}{Style.RESET_ALL}")
        if self.results:
            for port, service in sorted(self.results):
                print(f"{Fore.GREEN}Port {port} [ÖPPEN] - {service}{Style.RESET_ALL}")
        else:
            print(f"{Fore.RED}Inga öppna portar hittades{Style.RESET_ALL}")
        print(f"\n{Fore.CYAN}Skanning slutförd på {scan_duration:.0f} sekunder{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{len(self.results)} öppna portar hittades{Style.RESET_ALL}")
        
        # Fråga om användaren vill spara resultat
        save_choice = input(f"\n{Fore.CYAN}Spara resultat? (j/N): {Style.RESET_ALL}").strip().lower()
        if save_choice == 'j':
            self.save_results_interactive(self.results, host)

    def save_results_interactive(self, results, host):
        """Interaktiv funktion för att spara resultat i olika format"""
        print(f"\n{Fore.CYAN}Välj format för att spara resultat:{Style.RESET_ALL}")
        print(f"{Fore.BLUE}1. {Style.NORMAL}Textfil (standard)")
        print(f"{Fore.BLUE}2. {Style.NORMAL}CSV-fil")
        format_choice = input(f"{Fore.CYAN}Välj format (1-2) [1]: {Style.RESET_ALL}").strip() or "1"
        
        # Skapa filnamn baserat på värd och tid
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        if host == "multiple_hosts":
            filename_base = f"portscan_multiple_hosts_{timestamp}"
        else:
            filename_base = f"portscan_{host}_{timestamp}"
        
        if format_choice == "2":
            # Spara som CSV
            filename = f"{filename_base}.csv"
            self.save_to_csv(results, filename, host)
        else:
            # Spara som textfil (standard)
            filename = f"{filename_base}.txt"
            self.save_to_text(results, filename, host)
        
        print(f"{Fore.GREEN}Resultat sparade till: {filename}{Style.RESET_ALL}")

    def save_to_text(self, results, filename, host):
        """Sparar resultat till textfil"""
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(f"Portskanningsresultat\n")
                f.write(f"=====================\n")
                f.write(f"Datum: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                if host != "multiple_hosts":
                    f.write(f"Målvärd: {host}\n")
                else:
                    f.write(f"Mål: Flera värdar\n")
                f.write(f"\n")
                
                if host == "multiple_hosts":
                    # Hantera flera värdar
                    total_open_ports = 0
                    for current_host, host_results in results.items():
                        f.write(f"{current_host}:\n")
                        if host_results:
                            for port, service in sorted(host_results):
                                f.write(f"  Port {port}: {service}\n")
                                total_open_ports += 1
                        else:
                            f.write(f"  Inga öppna portar\n")
                        f.write(f"\n")
                    f.write(f"Sammanfattning: {total_open_ports} öppna portar totalt\n")
                else:
                    # Hantera enskild värd
                    if results:
                        for port, service in sorted(results):
                            f.write(f"Port {port}: {service}\n")
                        f.write(f"\nSammanfattning: {len(results)} öppna portar\n")
                    else:
                        f.write("Inga öppna portar hittades\n")
        except Exception as e:
            print(f"{Fore.RED}Fel vid sparande till textfil: {e}{Style.RESET_ALL}")

    def save_to_csv(self, results, filename, host):
        """Sparar resultat till CSV-fil"""
        try:
            with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
                writer = csv.writer(csvfile)
                
                # Skriv headers
                writer.writerow(['Datum', 'Värd', 'Port', 'Tjänst', 'Status'])
                
                if host == "multiple_hosts":
                    # Hantera flera värdar
                    for current_host, host_results in results.items():
                        if host_results:
                            for port, service in sorted(host_results):
                                writer.writerow([
                                    datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                                    current_host,
                                    port,
                                    service,
                                    'ÖPPEN'
                                ])
                        else:
                            writer.writerow([
                                datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                                current_host,
                                'N/A',
                                'Inga öppna portar',
                                'STÄNGD'
                            ])
                else:
                    # Hantera enskild värd
                    if results:
                        for port, service in sorted(results):
                            writer.writerow([
                                datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                                host,
                                port,
                                service,
                                'ÖPPEN'
                            ])
                    else:
                        writer.writerow([
                            datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                            host,
                            'N/A',
                            'Inga öppna portar',
                            'STÄNGD'
                        ])
        except Exception as e:
            print(f"{Fore.RED}Fel vid sparande till CSV-fil: {e}{Style.RESET_ALL}")

    def show_last_results(self):
        """Visar senaste skanningsresultaten"""
        if not self.results and not self.last_scan_host:
            print(f"{Fore.YELLOW}Inga tidigare resultat att visa.{Style.RESET_ALL}")
            return
        
        print(f"\n{Fore.MAGENTA}Senaste skanningsresultat:{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Målvärd: {self.last_scan_host or 'Okänt'}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Antal öppna portar: {len(self.results)}{Style.RESET_ALL}")
        print()
        
        if self.results:
            for port, service in sorted(self.results):
                print(f"{Fore.GREEN}Port {port}: {service}{Style.RESET_ALL}")
        else:
            print(f"{Fore.RED}Inga öppna portar hittades{Style.RESET_ALL}")

    def interactive_mode(self):
        """Interaktiv meny för användaren"""
        while True:
            self.print_header()
            print(Fore.BLUE + Style.BRIGHT + "Välj skanningstyp:" + Style.RESET_ALL)
            print(Fore.BLUE + "1. " + Style.NORMAL + "Enskild port")
            print(Fore.BLUE + "2. " + Style.NORMAL + "Portintervall (standard)")
            print(Fore.BLUE + "3. " + Style.NORMAL + "Portintervall (snabb)")
            print(Fore.BLUE + "4. " + Style.NORMAL + "Flera värdar")
            print(Fore.BLUE + "5. " + Style.NORMAL + "Kör tester")
            print(Fore.BLUE + "6. " + Style.NORMAL + "Visa senaste resultat")
            print(Fore.YELLOW + "7. " + Style.NORMAL + "Rensa skärmen")
            print(Fore.RED + "8. " + Style.NORMAL + "Avsluta")
            print()

            choice = input(f"{Fore.CYAN}Välj alternativ (1-8): {Style.RESET_ALL}").strip()

            if choice == "8":  # Avsluta
                print(f"{Fore.CYAN}Tack för att du använde portscanner!{Style.RESET_ALL}")
                break
            elif choice == "4":  # Flera värdar
                self.scan_multiple_hosts()
                input(f"\n{Fore.CYAN}Tryck Enter för att fortsätta...{Style.RESET_ALL}")
                continue
            elif choice == "5":  # Kör tester
                self.run_tests()
                input(f"\n{Fore.CYAN}Tryck Enter för att fortsätta...{Style.RESET_ALL}")
                continue
            elif choice == "6":  # kj senaste resultat
                self.show_last_results()
                input(f"\n{Fore.CYAN}Tryck Enter för att fortsätta...{Style.RESET_ALL}")
                continue
            elif choice == "7":  # Rensa skärm
                os.system('clear')
                continue

            # Få datoradress från användaren
            if choice in ["1", "2", "3"]:
                host = input(f"{Fore.CYAN}Ange målvärd [scanme.nmap.org]: {Style.RESET_ALL}").strip()
                if not host:
                    host = "scanme.nmap.org"  # Standardvärd

            # Tidsgräns
            timeout_input = input(f"{Fore.CYAN}Timeout i sekunder [1.0]: {Style.RESET_ALL}").strip()
            try:
                timeout = float(timeout_input) if timeout_input else 1.0
            except ValueError:
                timeout = 1.0

            print()

            try:
                if choice == "1":  # Enskild port
                    port_input = input(f"{Fore.CYAN}Ange port [80]: {Style.RESET_ALL}").strip()
                    port = int(port_input) if port_input else 80

                    self.print_header()
                    print(f"{Fore.CYAN}Mål: {host}{Style.RESET_ALL}")
                    print(f"{Fore.CYAN}Port: {port}{Style.RESET_ALL}")
                    print(f"{Fore.CYAN}Timeout: {timeout} sekund{Style.RESET_ALL}\n")

                    status, info = self.scan_single_port(host, port, timeout)

                    if status == "ÖPPEN":
                        print(f"{Fore.GREEN}Port {port}: {status} - {info}{Style.RESET_ALL}")
                    elif status == "STÄNGD":
                        print(f"{Fore.RED}Port {port}: {status} - {info}{Style.RESET_ALL}")
                    else:
                        print(f"{Fore.YELLOW}Port {port}: {status} - {info}{Style.RESET_ALL}")

                    self.results = [(port, info)] if status == "ÖPPEN" else []
                    self.last_scan_host = host

                elif choice == "2":  # Portintervall (standard)
                    start = int(input(f"{Fore.CYAN}Startport [20]: {Style.RESET_ALL}") or "20")
                    end = int(input(f"{Fore.CYAN}Slutport [100]: {Style.RESET_ALL}") or "100")

                    self.print_header()
                    self.scan_port_range(host, start, end, timeout)
                    self.show_results(host)

                elif choice == "3":  # Portintervall (snabb)
                    start = int(input(f"{Fore.CYAN}Startport [20]: {Style.RESET_ALL}") or "20")
                    end = int(input(f"{Fore.CYAN}Slutport [1000]: {Style.RESET_ALL}") or "1000")

                    self.print_header()
                    ports = list(range(start, end + 1))
                    self.threaded_scan(host, ports, timeout)
                    self.show_results(host)

            except ValueError:  # Ogiltigt portnummer
                print(f"{Fore.RED}Ogiltigt portnummer!{Style.RESET_ALL}")
            except KeyboardInterrupt:  # Användaren avbröt
                print(f"\n{Fore.RED}Skanning avbruten!{Style.RESET_ALL}")
            except Exception as e:  # Övriga fel
                print(f"{Fore.RED}Fel: {e}{Style.RESET_ALL}")

            if choice not in ["4", "5", "6", "7"]:  # Pausa efter skanning
                input(f"\n{Fore.CYAN}Tryck Enter för att fortsätta...{Style.RESET_ALL}")

    def run_tests(self):
        """Kör några snabba tester"""
        print(f"{Fore.MAGENTA}Kör testning...\n{'=' * 20}{Style.RESET_ALL}")
        tests = [
            ("Test på scanme.nmap.org:80", "scanme.nmap.org", 80),
            ("Test på scanme.nmap.org:22", "scanme.nmap.org", 22),
            ("Test ogiltigt värdnamn", "ogiltigt.värdnamn.xyz", 80),
            ("Test stängd port", "scanme.nmap.org", 999),
        ]
        passed, total = 0, len(tests)
        for test_name, host, port in tests:
            try:
                print(f"{Fore.CYAN}Kör: {test_name}... {Style.RESET_ALL}", end='')
                status, info = self.scan_single_port(host, port, 2.0)
                if test_name.startswith("Test på scanme") and status == "ÖPPEN":
                    print(f"{Fore.GREEN}PASS{Style.RESET_ALL}"); passed += 1
                elif test_name.startswith("Test ogiltigt") and status == "DNS_ERROR":
                    print(f"{Fore.GREEN}PASS{Style.RESET_ALL}"); passed += 1
                elif test_name.startswith("Test stängd") and status in ["STÄNGD", "TIMEOUT"]:
                    print(f"{Fore.GREEN}PASS{Style.RESET_ALL}"); passed += 1
                else:
                    print(f"{Fore.RED}FAIL ({status}){Style.RESET_ALL}")
            except Exception as e:
                print(f"{Fore.RED}ERROR: {e}{Style.RESET_ALL}")
        print(f"\n{Fore.MAGENTA}Testresultat: {passed}/{total} tester godkända{Style.RESET_ALL}")
        return passed == total


def main():
    """Huvud: hanterar argument och kör scanner"""
    parser = argparse.ArgumentParser(description="portscanner v2.0")
    parser.add_argument("host", nargs='?', help="Målvärd att skanna")
    parser.add_argument("-s", "--start", type=int, default=20, help="Startport")
    parser.add_argument("-e", "--end", type=int, default=100, help="Slutport")
    parser.add_argument("-t", "--timeout", type=float, default=1.0, help="Timeout")
    parser.add_argument("-f", "--fast", action='store_true', help="Snabb skanning")

    args = parser.parse_args()  # Tolka kommandoradsargument
    scanner = Portscanner()  # Skapa scanner-instans

    try:
        if args.host:  # Om värd angavs som argument
            scanner.print_header()
            if args.fast:  # Snabb skanning
                ports = list(range(args.start, args.end + 1))
                scanner.threaded_scan(args.host, ports, args.timeout)
            else:  # Standard skanning
                scanner.scan_port_range(args.host, args.start, args.end, args.timeout)
            scanner.show_results(args.host)
        else:  # Interaktivt läge
            scanner.show_security_warning()
            scanner.interactive_mode()

    except KeyboardInterrupt:  # Hantera Ctrl+C
        print(f"\n{Fore.RED}Programmet avbrutet!{Style.RESET_ALL}")
    except Exception as e:  # Hantera övriga fel
        print(f"{Fore.RED}Fel: {e}{Style.RESET_ALL}")


if __name__ == "__main__":
    main()  # Kör huvudfunktionen när skriptet körs direkt