# Relatorio - opção 1 

## 1. Sumário Executivo
Em um ambiente Docker controlado, um WAF (ModSecurity com OWASP CRS) protege uma aplicação vulnerável. O laboratório simulou ataques de SQL Injection e XSS executados de um container Kali para demonstrar a eficácia das regras de defesa.

**Resultado — nível de proteção**

| Modo do WAF        | Proteção alcançada | Observação |
|--------------------|--------------------|-----------|
| Detection Only     | Baixo / Médio      | Ataques registrados, não impedidos. Útil para calibrar regras. |
| Blocking Mode      | Alto               | Ataques detectados e bloqueados (ex.: 403), aplicação protegida. |

> **Resumo:** com o WAF em detecção a proteção é limitada; ao ativar bloqueio, o nível de proteção aumenta para **alto**, pois as tentativas de SQLi e XSS foram neutralizadas.

## 2. Objetivo e Escopo
O objetivo foi mostrar o WAF em ação e sua eficácia na proteção da aplicação web.
- Alvo do ataque: aplicação DVWA (Damn Vulnerable Web Application).
- Limites do teste: apenas ataques de SQL Injection (SQLi) e Cross-Site Scripting (XSS).

## 3. Arquitetura (Diagrama)
A arquitetura foi feita para simular um fluxo de trafego realista

![Diagrama](diagrama/Diagrama.png)

**Camadas**

- Ataque: Kali (192.168.35.11) — gera tráfego malicioso (SQLi, XSS).

- Perímetro / WAF: ModSecurity+CRS (192.168.35.30:8080) — filtra/loga e bloqueia requisições.

- Aplicação: DVWA (192.168.35.40:80) — backend vulnerável, recebe só tráfego permitido.

- Observabilidade: Dozzle (192.168.35.50:9999) — exibe logs em tempo real.
 
- Resposta: Analista — monitora Dozzle e ajusta defesa (regras/iptable).

**Fluxo**
Kali → (HTTP 8080) → WAF → [se limpo] → DVWA
WAF → gera logs → Dozzle → Analista
Analista → ajustes (WAF / iptables) → rede

## 4. Metodologia

1. **Detecção:** O WAF, em `MODSEC_RULE_ENGINE=DetectionOnly` (modo detecção), identificou os ataques de SQLi e XSS sem bloqueá-los, retornando código HTTP **302**.

2. **bloqueio:** O WAF, agora em `MODSEC_RULE_ENGINE=On` (modo bloqueio), impediu os mesmos ataques que antes passavam, retornando código HTTP **403**.

3. **resposta:** Todos os ataques foram registrados no Dozzle, com seus respectivos códigos HTTP e IDs de regra CRS.

**critérios de sucesso:** Tanto o modo de detecção quanto o de bloqueio funcionaram **100%**, detectando e/ou bloqueando todos os ataques simulados.

## 5. Execução e Evidências
- ![SQLi](logs/logsqlipassa.png)
  **detalhes:**Esse log tem oh codigo HTTP:302, ele mostra como foi detectado um SQLi mas não bloqueia ele
  - ![XSS](logs/logxsspassa.png)
  **detalhes:**Esse log possui oh mesmo codigo HTTP:302, tambem detecta um ataque mas agora XSS e tambem não bloqueia ele
  **Resultado**Nos dois logs ambos ataques foram detectados mas não foram bloqueados

**Modo blocking (403 + logs CRS)**
  - xss
   ```json
   [
  {
    "msg": "SQL Injection Attempt",
    "uri": "/vulnerabilities/sqli/?id=1'+OR+'1'='1'--+-&Submit=Submit",
    "http_code": 403,
    "secrules_engine": "On",
    "src": "192.168.35.11"
  },
  {
    "id": "941100",
    "msg": "XSS Attack via libInjection",
    "uri": "/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%28%22XSS%22%29%3C/script%3E",
    "http_code": 403,
    "secrules_engine": "On",
    "src": "192.168.35.11"
  },
  {
    "id": "91110",
    "msg": "XSS Filter Category 1: Script Tag Vector",
    "uri": "/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%281%29%3C/script%3E",
    "http_code": 403,
    "secrules_engine": "On",
    "src": "192.168.35.11"
  },
  {
    "id": "941160",
    "msg": "Noscript XSS InjectionChecker: HTML Injection",
    "uri": "/vulnerabilities/xss_r/?name=%3Cnoscript%3ENoScript%3C/noscript%3E",
    "http_code": 403,
    "secrules_engine": "On",
    "src": "192.168.35.11"
  },
  {
    "id": "911390",
    "msg": "JavaScript Method Detected",
    "uri": "/vulnerabilities/xss_r/?name=%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E",
    "http_code": 403,
    "secrules_engine": "On",
    "src": "192.168.35.11"
  },
  {
    "id": "949110",
    "msg": "Inbound Anomaly Score Exceeded (Total Score: 20)",
    "uri": "/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%28%22score%22%29%3C/script%3E",
    "http_code": 403,
    "secrules_engine": "On",
    "src": "192.168.35.11"
  }
  ]
    ```
- ![XSS](logxssblock.png)

- sqli
```json
[
  {
    "id": "942100",
    "msg": "SQL Injection Attack detected via libInjection",
    "uri": "/vulnerabilities/sqli/?id=1'+OR+'1'='1'--+-&Submit=Submit",
    "http_code": 403,
    "secrules_engine": "On",
    "src": "192.168.35.11"
  },
  {
    "id": "949110",
    "msg": "Inbound Anomaly Score Exceeded (Total Score: 5)",
    "uri": "/vulnerabilities/sqli/?id=1'+OR+'1'='1'--+-&Submit=Submit",
    "http_code": 403,
    "secrules_engine": "On",
    "src": "192.168.35.11"
  }
]
```
![SQLi](logsqliblock.png)

**iptables/tcpdump, tuning, decisões**







## 6. Resposta a Incidente (NIST IR)
  **Detecção:** primeiro foi detectado um nmap depois  os ataques com sqli e xss

  **Contenção:** Reconfiguração do WAF para : DetectionOnly = on e restartando o container

  **Erradicação:** Agora os ataques em sqli e xss foram bloqueados em vez de so detectados

  **Recuperação:**  Recuperação não necessaria ja que os ataques foram bloqueados sem danos reais

  **Lições Aprendidas:** Mostra como um WAF bem configurado pode ser uma defesa poderosa

## 7. Recomendações (80/20)

1. **Manter MODSEC_RULE_ENGINE=On permanente**  
   - Esforço: baixo  
   - Impacto: alto  

2. **Defesa contra outros tipos de ataques**  
   - Esforço: alto  
   - Impacto: alto  

3. **Usar porta 443 (HTTPS)**  
   - Esforço: médio  
   - Impacto: médio  

4. **Implementar um SIEM para melhor leitura de logs**  
   - Esforço: alto  
   - Impacto: alto  

5. **Ter backup e plano de disaster recovery**  
   - Esforço: médio  
   - Impacto: médio  

## 8.  Conclusão
 Este laboratório demonstrou que, mesmo com uma proteção básica implementada pelo WAF, é possível detectar e bloquear ataques como SQLi e XSS. No entanto, também evidencia que nenhuma medida de segurança é totalmente infalível — sempre podem surgir novas técnicas de ataque. A proteção deve ser contínua, combinando ferramentas, monitoramento e boas práticas de segurança.



 ## ANEXOS
**logs**
  - ![SQLi bloqueado](logs/logsqliblock.png)
  - ![SQLi passou](logs/logsqlipassa.png)
  - ![XSS bloqueado](logs/logxssblock.png)
  - ![XSS passou](logs/logxsspassa.png)
**scripts**
  - ![code sqli b](Scripts/codesqliblock.png)
  - ![code sqli p](Scripts/codesqlipassa.png)
  - ![code xss b](Scripts/codexssblock.png)
  - ![code xss p](Scripts/codexsspassa.png)
**diagrama**
- ![diagrama](diagrama/Diagrama.png)