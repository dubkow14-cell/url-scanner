#!/usr/bin/env python3
"""
URL Scanner - проверка ссылок на фишинг и вредоносность
Educational & Practical tool
"""

import requests
import hashlib
import sys
from urllib.parse import urlparse
import time
from datetime import datetime

class URLScanner:
    def __init__(self):
        self.results = {}
        
        # База подозрительных доменов (локальная)
        self.suspicious_domains = [
            "login-security-verify.com",
            "account-verify.ru",
            "secure-update.ru",
            "bank-verify.com",
            "paypal-security.com",
            "apple-id-verify.net"
        ]
        
        # Подозрительные слова в URL
        self.suspicious_words = [
            "login", "verify", "secure", "update", "confirm",
            "authenticate", "signin", "banking", "payment"
        ]
    
    def check_url(self, url):
        """Основная функция проверки URL"""
        print(f"\n🔍 Анализирую: {url}")
        print("=" * 60)
        
        issues = []
        warnings = []
        
        # 1. Проверка структуры URL
        parsed = urlparse(url)
        
        # Проверка на HTTPS
        if parsed.scheme != "https":
            warnings.append("❌ НЕТ HTTPS! Данные передаются в открытом виде")
        else:
            self.results["https"] = True
            print("✅ HTTPS: Защищённое соединение")
        
        # 2. Проверка на подозрительные домены
        domain = parsed.netloc.lower()
        for suspicious in self.suspicious_domains:
            if suspicious in domain:
                issues.append(f"⚠️ Подозрительный домен: {suspicious}")
        
        # 3. Проверка на подозрительные слова
        url_lower = url.lower()
        for word in self.suspicious_words:
            if word in url_lower:
                warnings.append(f"⚠️ Найдено подозрительное слово: {word}")
        
        # 4. Проверка длинного URL (часто у фишеров)
        if len(url) > 100:
            warnings.append("⚠️ Очень длинный URL (возможно скрыт реальный адрес)")
        
        # 5. Проверка на IP-адрес вместо домена
        if "http://" in url and any(c.isdigit() for c in domain[:10]):
            issues.append("⚠️ Используется IP-адрес вместо домена (подозрительно!)")
        
        # 6. Проверка через Google Safe Browsing API (если есть ключ)
        # Для начала используем локальную проверку
        
        # 7. Проверка живости сайта
        try:
            response = requests.get(url, timeout=5, allow_redirects=False)
            print(f"📡 Статус: {response.status_code}")
            if response.status_code == 301 or response.status_code == 302:
                location = response.headers.get('Location', 'неизвестно')
                print(f"🔄 Редирект на: {location[:80]}")
                warnings.append(f"Есть редирект на: {location[:50]}...")
        except requests.exceptions.Timeout:
            issues.append("❌ Таймаут — сайт не отвечает")
        except requests.exceptions.ConnectionError:
            issues.append("❌ Нет соединения с сайтом")
        except Exception as e:
            pass
        
        # Вывод результатов
        print("\n" + "=" * 60)
        print("📊 РЕЗУЛЬТАТЫ ПРОВЕРКИ:")
        print("=" * 60)
        
        if issues:
            print("\n🔴 ОПАСНОСТИ:")
            for issue in issues:
                print(f"  {issue}")
        else:
            print("\n✅ Крупных опасностей не обнаружено")
        
        if warnings:
            print("\n🟡 ПРЕДУПРЕЖДЕНИЯ:")
            for warning in warnings:
                print(f"  {warning}")
        
        # Общая оценка
        print("\n" + "=" * 60)
        if issues:
            print("🔴 ВЕРДИКТ: Ссылка НЕБЕЗОПАСНА! Не переходите по ней.")
        elif warnings:
            print("🟡 ВЕРДИКТ: Ссылка подозрительна. Будьте осторожны.")
        else:
            print("🟢 ВЕРДИКТ: Ссылка выглядит безопасной.")
        
        return len(issues) == 0
    
    def batch_scan(self, urls):
        """Массовая проверка ссылок"""
        print(f"\n🚀 Запуск массовой проверки {len(urls)} ссылок")
        print("=" * 60)
        
        results = {}
        for i, url in enumerate(urls, 1):
            print(f"\n[{i}/{len(urls)}]")
            safe = self.check_url(url)
            results[url] = safe
            time.sleep(0.5)  # Не спамим сервер
        
        return results

def main():
    print("=" * 60)
    print("🛡️  URL Scanner - Антифишинг инструмент")
    print("=" * 60)
    
    scanner = URLScanner()
    
    if len(sys.argv) < 2:
        print("\nИспользование:")
        print("  python3 url_scanner.py <url>")
        print("\nПримеры:")
        print("  python3 url_scanner.py https://google.com")
        print("  python3 url_scanner.py http://login-verify.ru")
        print("\nИли массовая проверка из файла:")
        print("  python3 url_scanner.py -f urls.txt")
        sys.exit(1)
    
    if sys.argv[1] == "-f" and len(sys.argv) > 2:
        # Массовая проверка
        with open(sys.argv[2], 'r') as f:
            urls = [line.strip() for line in f if line.strip()]
        scanner.batch_scan(urls)
    else:
        # Одиночная проверка
        scanner.check_url(sys.argv[1])

if __name__ == "__main__":
    main()
