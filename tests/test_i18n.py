# -*- coding: utf-8 -*-
import i18n
from i18n import SUPPORTED, flatten_keys, load_locale, locale_key_sets, normalize_lang, translate

i18n._CACHE.clear()


def test_three_languages_present():
    assert set(SUPPORTED) == {"pt-BR", "en", "es"}
    for code in SUPPORTED:
        data = load_locale(code)
        assert "nav" in data and "login" in data


def test_key_parity():
    sets = locale_key_sets()
    base = sets["pt-BR"]
    assert base
    for code, keys in sets.items():
        assert keys == base, "chaves diferentes em %s: %s" % (code, sorted(base.symmetric_difference(keys)))


def test_normalize_and_translate():
    assert normalize_lang("pt") == "pt-BR"
    assert normalize_lang("es-MX") == "es"
    assert normalize_lang("en-US") == "en"
    assert translate("en", "nav.login") == "Sign in"
    assert translate("es", "nav.settings") == "Configuración"
    assert translate("pt-BR", "colors.restore") == "Restaurar padrão"
    assert translate("en", "colors.restore") == "Restore defaults"
    assert translate("es", "colors.auto") == "Automático"
    assert translate("en", "home.others") == "Other devices on the network"
    assert translate("en", "home.dedicated") == "Monitored Servers"
    assert translate("pt-BR", "home.dedicated") == "Servidores Monitorados"
    assert translate("es", "home.dedicated") == "Servidores Monitoreados"
    assert translate("pt-BR", "settings.incomingKey") == "Chave de agente de entrada"
    assert translate("pt-BR", "settings.serverPorts") == "Portas"
    assert translate("en", "settings.serverPorts") == "Ports"
    assert translate("en", "home.portsSummary") == "{total} Ports = {system} System + {scanned} Scanned"
    assert translate("pt-BR", "home.systemPortsOnly") == "{n} Portas do Sistema"
    assert translate("es", "settings.copyAddress") == "Copiar Dirección"
    assert translate("pt-BR", "colors.names.0") == "Branco/Cinza"
    assert translate("en", "settings.copyKey") == "Copy Key"
    assert translate("es", "settings.serverPorts") == "Puertos"
    assert translate("en", "device.router") == "Router"
    assert translate("es", "home.noRange") == "Todavía no hay un servidor monitoreado."
    assert translate("pt-BR", "device.privateMac") == "MAC privado"
    assert translate("en", "device.connectedTo") == "Connected to"
    assert translate("es", "device.latency") == "Latencia"
    assert translate("pt-BR", "settings.discoverBtn") == "Identificar aparelhos na minha rede"
    assert translate("en", "settings.export") == "Export configuration (JSON)"
    assert translate("es", "settings.addMonitor") == "Añadir al monitor"
    assert translate("en", "settings.pluginLimit")
    assert translate("pt-BR", "settings.localTruenas")
    assert translate("es", "pdf.title")
    assert SUPPORTED[0] == "en"
