# Scanner de Redes Wi-Fi (Linux)

Script simples em Python para listar redes Wi-Fi disponíveis em sistemas Linux.

## Requisitos
- Python 3.8+
- Pelo menos um dos comandos instalados: `nmcli`, `iwlist` ou `iw`.
  - Em distribuições modernas, `nmcli` (NetworkManager) costuma já estar presente.
  - `iwlist` está no pacote `wireless-tools`.
  - `iw` está no pacote `iw`.

## Uso
```bash
python scan_wifi.py              # Saída em tabela
python scan_wifi.py --json       # Saída em JSON
python scan_wifi.py --limit 10   # Limita a 10 redes
python scan_wifi.py --interface wlan0  # Força interface
```

Combine flags:
```bash
python scan_wifi.py --json --limit 5
```

## Exemplo de saída (tabela)
```
SSID                            | BSSID              | SINAL | SEGURANÇA     | CANAL | FREQ
--------------------------------+--------------------+-------+---------------+-------+------
MinhaRede                       | AA:BB:CC:DD:EE:FF  | 70    | WPA2          | 6     | 2437
RedeConvidados                  | 11:22:33:44:55:66  | 55    | WPA2/WPA      | 1     | 2412
<oculto>                        | 77:88:99:AA:BB:CC  | 42    | OPEN          | 11    | 2462
```

## Exemplo de saída (JSON)
```json
[
  {
    "ssid": "MinhaRede",
    "bssid": "AA:BB:CC:DD:EE:FF",
    "signal": "70",
    "security": "WPA2",
    "channel": "6",
    "frequency": "2437",
    "in_use": true
  }
]
```

## Notas
- Se nenhum comando suportado for encontrado, a lista ficará vazia.
- Alguns métodos (iwlist / iw) podem exigir privilégios elevados para mostrar todos os resultados.
- SSIDs ocultos aparecem como `<oculto>`.

## Próximos Passos (opcional)
- Adicionar exportação para CSV.
- Adicionar filtro por força de sinal mínima.
- Integrar com biblioteca `pyroute2` para escaneamento puro sem comandos externos.
- Adicionar flag para ordenar ascendente ou mostrar qualidade estimada.

## Recuperar senha de rede salva
Se você perdeu a senha de uma rede que já está configurada neste computador, pode tentar recuperar o PSK (somente redes WPA/WPA2 pessoais) com:

```bash
sudo python3 recover_wifi_password.py --listar         # lista conexões Wi-Fi salvas
sudo python3 recover_wifi_password.py --ssid Vinicius306
sudo python3 recover_wifi_password.py --ssid Vinicius306 --json
```

Notas importantes:
- Use apenas em redes que são suas ou para as quais você tem autorização.
- Em alguns casos a senha pode não aparecer porque: rede corporativa (EAP), segredo armazenado no gerenciador de chaves, ou não está salva neste host.
- Pode ser necessário `sudo` para ler arquivos em `/etc/NetworkManager/system-connections/`.

## Licença
Uso livre (domínio público / Unlicense). Ajuste conforme sua necessidade.
