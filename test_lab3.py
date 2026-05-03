import unittest
import sys

try:
    from lab3 import calculate_threshold, decide_block, check_protocol, decide_block_with_protocol
except ImportError:
    print("Ошибка: не удалось импортировать функции из lab3.py")
    sys.exit(1)


class TestWSDLContainer(unittest.TestCase):
    """Класс с модульными тестами контейнера защиты WSDL-сервисов (версия 2.0)"""


    def test_01_threshold_calculation(self):
        """TC-01: Расчёт порога блокировки"""
        result = calculate_threshold(R=120, T=60, N=40)
        self.assertEqual(result, 180.0)

    def test_02_block_when_exceeds_threshold(self):
        """TC-02: Блокировка IP при превышении порога"""
        result = decide_block(request_count=183, threshold=180)
        self.assertEqual(result, "ЗАБЛОКИРОВАН")

    def test_03_block_when_equals_threshold(self):
        """TC-03: Блокировка IP при равенстве порогу"""
        result = decide_block(request_count=180, threshold=180)
        self.assertEqual(result, "ЗАБЛОКИРОВАН")

    def test_04_allow_when_below_threshold(self):
        """TC-04: Разрешение IP при запросах ниже порога"""
        result = decide_block(request_count=60, threshold=180)
        self.assertEqual(result, "РАЗРЕШЕН")

    def test_05_division_by_zero_handling(self):
        """TC-05: Обработка деления на ноль"""
        with self.assertRaises(Exception):
            calculate_threshold(R=120, T=60, N=0)

    #  НОВЫЕ ТЕСТЫ (для версии 2.0)

    def test_06_check_protocol_https(self):
        """TC-06: Определение протокола HTTPS"""
        result = check_protocol("HTTPS")
        self.assertTrue(result)

    def test_07_check_protocol_http(self):
        """TC-07: Определение протокола HTTP"""
        result = check_protocol("HTTP")
        self.assertFalse(result)

    def test_08_block_by_http_protocol(self):
        """TC-08: Блокировка IP при использовании HTTP (любые запросы)"""
        result = decide_block_with_protocol(request_count=60, threshold=180, protocol="HTTP")
        self.assertEqual(result, "ЗАБЛОКИРОВАН (HTTP)")

    def test_09_allow_by_https_below_threshold(self):
        """TC-09: Разрешение IP при HTTPS и запросах ниже порога"""
        result = decide_block_with_protocol(request_count=60, threshold=180, protocol="HTTPS")
        self.assertEqual(result, "РАЗРЕШЕН")

    def test_10_block_by_https_above_threshold(self):
        """TC-10: Блокировка IP при HTTPS и запросах выше порога"""
        result = decide_block_with_protocol(request_count=183, threshold=180, protocol="HTTPS")
        self.assertEqual(result, "ЗАБЛОКИРОВАН")


if __name__ == "__main__":
    print("\n" + "=" * 70)
    print(" ЛАБОРАТОРНАЯ РАБОТА №8")
    print(" Тестирование модифицированного контейнера защиты WSDL-сервисов")
    print("=" * 70 + "\n")
    unittest.main(verbosity=2)