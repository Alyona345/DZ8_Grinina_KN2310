import matplotlib
matplotlib.use('Agg')
from sympy import *
import matplotlib.pyplot as plt


def calculate_threshold(R, T, N):
    """Расчёт порога блокировки: (R * T) / N"""
    if N == 0:
        raise ValueError("Делитель N не может быть равен нулю")
    return float((R * T) / N)


def decide_block(request_count, threshold):
    """Определение статуса IP: ЗАБЛОКИРОВАН если запросы >= порога, иначе РАЗРЕШЕН"""
    if request_count >= threshold:
        return "ЗАБЛОКИРОВАН"
    return "РАЗРЕШЕН"


def calculate_scan(intensity, threshold):
    """Расчёт вероятности сканирования WSDL (%) с ограничением 95%"""
    if intensity <= threshold:
        p = (intensity / threshold) * 30
    else:
        p = 30 + (intensity - threshold) / threshold * 65
    if p > 95:
        p = 95
    return round(p, 2)


#Модификация контейнера: поддержка HTTPS
def check_protocol(protocol):
    """Проверка протокола: возвращает True если HTTPS, False если HTTP"""
    return protocol.upper() == "HTTPS"


def decide_block_with_protocol(request_count, threshold, protocol):
    """
    Расширенная блокировка с учётом протокола.
    Блокирует IP если:
      - используется незащищённый протокол HTTP, или
      - количество запросов превышает порог блокировки.
    """
    if not check_protocol(protocol):
        return "ЗАБЛОКИРОВАН (HTTP)"
    if request_count >= threshold:
        return "ЗАБЛОКИРОВАН"
    return "РАЗРЕШЕН"


#Расчёт порога блокировки
BASE_RPS = 120
WINDOW = 60
IPS_COUNT = 40

THRESHOLD = calculate_threshold(R=BASE_RPS, T=WINDOW, N=IPS_COUNT)

#IP-адреса и количество запросов
ip_addresses = [
    "192.165.1.10",
    "192.168.1.11",
    "10.0.0.5",
    "192.168.1.12",
    "172.16.0.3",
    "192.165.1.13",
    "10.0.0.15",
    "192.168.1.14",
    "192.168.1.15",
    "10.0.0.20"
]

requests_per_ip = [
    183,
    60,
    190,
    60,
    187,
    49,
    203,
    39,
    60,
    198
]

#Протокол каждого соединения (модификация: контейнер теперь отслеживает протокол)
protocols_per_ip = [
    "HTTPS",
    "HTTP",
    "HTTPS",
    "HTTPS",
    "HTTP",
    "HTTPS",
    "HTTPS",
    "HTTP",
    "HTTPS",
    "HTTPS"
]

blocked_status = []
blocked_ips = []
allowed_ips = []

#Модификация: блокировка учитывает протокол соединения
for i in range(len(ip_addresses)):
    status = decide_block_with_protocol(
        request_count=requests_per_ip[i],
        threshold=THRESHOLD,
        protocol=protocols_per_ip[i]
    )
    blocked_status.append(status)
    if status == "РАЗРЕШЕН":
        allowed_ips.append(ip_addresses[i])
    else:
        blocked_ips.append(ip_addresses[i])


if __name__ == "__main__":
    print(f"Порог блокировки: {THRESHOLD:.0f} запросов за {WINDOW} сек")

    #Таблица с результатами
    print("Таблица с результатами")
    print(f"{'IP-адрес':15} {'Запросов/мин':>12}   {'Протокол':7}   Статус")
    for i in range(len(ip_addresses)):
        print(f"{ip_addresses[i]:15} {requests_per_ip[i]:12}   {protocols_per_ip[i]:7}   {blocked_status[i]}")

    http_blocked = sum(1 for s in blocked_status if s == "ЗАБЛОКИРОВАН (HTTP)")
    rate_blocked = sum(1 for s in blocked_status if s == "ЗАБЛОКИРОВАН")
    print(f"\nИТОГО:")
    print(f"  - Разрешено: {len(allowed_ips)} IP")
    print(f"  - Заблокировано по превышению порога: {rate_blocked} IP")
    print(f"  - Заблокировано по протоколу HTTP: {http_blocked} IP")

    print(f"\nЗаблокированные IP (нарушители):")
    for ip in blocked_ips:
        print(f"  {ip}")

    #Визуализация
    #График 13
    plt.figure()
    colors = ['red' if s != "РАЗРЕШЕН" else 'green' for s in blocked_status]
    plt.bar(ip_addresses, requests_per_ip, color=colors, edgecolor='black')
    plt.axhline(y=THRESHOLD, color='red', linestyle='--')
    plt.title("Активность IP-адресов")
    plt.xlabel("IP-адрес")
    plt.ylabel("Запросов в минуту")
    plt.xticks(rotation=45)
    plt.tight_layout()
    plt.savefig("chart13.png")

    #График 14
    plt.figure()

    allowed_reqs = []
    blocked_reqs = []

    for i in range(len(ip_addresses)):
        if blocked_status[i] == "РАЗРЕШЕН":
            allowed_reqs.append(requests_per_ip[i])
        else:
            blocked_reqs.append(requests_per_ip[i])

    avg_allowed = sum(allowed_reqs) / len(allowed_reqs) if allowed_reqs else 0
    avg_blocked = sum(blocked_reqs) / len(blocked_reqs) if blocked_reqs else 0

    x = [1, 2]
    width = 0.35

    plt.bar(x[0], avg_allowed, width, color='green', edgecolor='black')
    plt.bar(x[1], avg_blocked, width, color='red', edgecolor='black')
    plt.axhline(y=THRESHOLD, color='blue', linestyle='--',)
    plt.title("Средняя активность IP-адресов")
    plt.xlabel("Статус IP")
    plt.ylabel("Запросов в минуту")
    plt.xticks(x, ['Разрешённые', 'Заблокированные'])
    plt.tight_layout()
    plt.savefig("chart14.png")

    #График 15
    plt.figure()
    pie_data = [len(blocked_ips), len(allowed_ips)]
    pie_labels = [f"Заблокировано\n{len(blocked_ips)} IP", f"Разрешено\n{len(allowed_ips)} IP"]
    pie_colors = ['red', 'green']
    plt.pie(pie_data, labels=pie_labels, autopct="%1.0f%%", colors=pie_colors)
    plt.title("Статус IP-адресов")
    plt.savefig("chart15.png")

    #График 16
    lam = [20, 40, 60, 80, 100, 120, 140, 160, 180, 200]
    prob = []
    for l in lam:
        if l <= THRESHOLD:
            p = (l / THRESHOLD) * 30
        else:
            p = 30 + (l - THRESHOLD) / THRESHOLD * 65
        if p > 95:
            p = 95
        prob.append(p)

    plt.figure()
    plt.bar(lam, prob, color='orange', edgecolor='black')
    plt.axhline(y=50, color='red', linestyle='--')
    plt.title("Вероятность сканирования WSDL в зависимости от интенсивности")
    plt.xlabel("Интенсивность запросов (запросов в минуту)")
    plt.ylabel("Вероятность превышения порога (%)")
    plt.xticks(lam, rotation=45)
    plt.grid(True, alpha=0.3, axis='y')
    plt.tight_layout()
    plt.savefig("chart16.png")

    #График 17
    plt.figure()
    if len(blocked_ips) > 0:
        blocked_data = []
        for i in range(len(ip_addresses)):
            if blocked_status[i] != "РАЗРЕШЕН":
                blocked_data.append((ip_addresses[i], requests_per_ip[i]))

        for i in range(len(blocked_data)):
            for j in range(i+1, len(blocked_data)):
                if blocked_data[j][1] > blocked_data[i][1]:
                    blocked_data[i], blocked_data[j] = blocked_data[j], blocked_data[i]

        top_ips = [x[0] for x in blocked_data[:5]]
        top_req = [x[1] for x in blocked_data[:5]]

        plt.barh(top_ips, top_req, color='red')
        plt.axvline(x=THRESHOLD, color='blue', linestyle='--')
        plt.title("Топ нарушителей (заблокированные IP)")
        plt.xlabel("Количество запросов в минуту")
        plt.tight_layout()
    plt.savefig("chart17.png")

    #График 18
    ranges = ['0-30', '31-60', '61-90', '91-120', '121-150', '151+']
    counts = [0, 0, 0, 0, 0, 0]

    for req in requests_per_ip:
        if req <= 30:
            counts[0] += 1
        elif req <= 60:
            counts[1] += 1
        elif req <= 90:
            counts[2] += 1
        elif req <= 120:
            counts[3] += 1
        elif req <= 150:
            counts[4] += 1
        else:
            counts[5] += 1

    plt.figure()
    plt.bar(ranges, counts, color='purple', edgecolor='black')
    plt.title("Распределение IP по диапазонам активности")
    plt.xlabel("Диапазон запросов в минуту")
    plt.ylabel("Количество IP")
    plt.tight_layout()
    plt.savefig("chart18.png")

    #График 19 (новый): Распределение по протоколам
    https_count = protocols_per_ip.count("HTTPS")
    http_count = protocols_per_ip.count("HTTP")
    plt.figure()
    plt.bar(["HTTPS", "HTTP"], [https_count, http_count],
            color=['#28a745', '#dc3545'], edgecolor='black')
    plt.title("Распределение соединений по протоколам")
    plt.xlabel("Протокол")
    plt.ylabel("Количество IP")
    plt.tight_layout()
    plt.savefig("chart19.png")
