#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# vim: set fileencoding=utf-8:noet

##  Copyright 2024 Bashclub https://github.com/bashclub
##  BSD-2-Clause
##
##  Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
##
##  1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
##
##  2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
##
## THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
## THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS
## BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
## GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
## LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## OPNsense CheckMK Agent
## to install
## copy to /usr/local/etc/rc.syshook.d/start/99-checkmk_agent and chmod +x
##
##  default config file /usr/local/etc/checkmk.conf
##
## for server-side implementation of 
##      * smart     - plugin os-smart (smartctl) and the Checkmk agent plugin smart_posix in /usr/local/check_mk_agent/plugins/
##                    (with skipcheck: smartinfo), or for the section disk_smart_info the mkp from https://github.com/bashclub/checkmk-smart
##      * squid     - install the mkp from https://exchange.checkmk.com/p/squid and forwarder -> listen on loopback active

##  task types2
##  speedtest|proxy|ssh|nmap|domain|blocklist
##


__VERSION__ = "1.2.23"

import sys
import os
import shlex
import glob
import re
import time
import json
import socket
import signal
import struct
import subprocess
import pwd
import platform
import threading
import ipaddress
import base64
import traceback
import syslog
import requests
import hashlib
import csv
import shutil
from urllib3.connection import HTTPConnection
from urllib3.connectionpool import HTTPConnectionPool
from requests.adapters import HTTPAdapter
from cryptography import x509
from cryptography.hazmat.backends import default_backend as crypto_default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from datetime import datetime
from xml.etree import cElementTree as ELementTree
from collections import Counter,defaultdict
from pprint import pprint,pformat
from socketserver import TCPServer,StreamRequestHandler

import unbound
unbound.RR_TYPE_TLSA = 52
unbound.RR_TYPE_SPF = unbound.RR_TYPE_TXT
from OpenSSL import SSL,crypto
from binascii import b2a_hex
from datetime import datetime

SCRIPTPATH = os.path.abspath(__file__)
SYSHOOK_METHOD = re.findall(r"rc\.syshook\.d\/(start|stop)/",SCRIPTPATH)
BASEDIR = "/usr/local/check_mk_agent"
VARDIR = "/var/lib/check_mk_agent"
CHECKMK_CONFIG = "/usr/local/etc/checkmk.conf"
MK_CONFDIR = os.path.dirname(CHECKMK_CONFIG)
LOCALDIR = os.path.join(BASEDIR,"local")
PLUGINSDIR = os.path.join(BASEDIR,"plugins")
SPOOLDIR = os.path.join(VARDIR,"spool")
TASKDIR = os.path.join(BASEDIR,"tasks")
TASKFILE_KEYS = "service|type|interval|interface|disabled|ipaddress|hostname|domain|port|piggyback|sshoptions|options|tenant"
TASKFILE_REGEX = re.compile(rf"^({TASKFILE_KEYS}):\s*(.*?)(?:\s+#|$)",re.M)
MAX_SIMULATAN_THREADS = 4

## releases come from main, test versions from testing (--update testing)
UPDATE_REPO_URL = "https://code.bashclub.org/bashclub/checkmk-opnsense-agent"
UPDATE_API_URL = "https://code.bashclub.org/api/v1/repos/bashclub/checkmk-opnsense-agent/contents/opnsense_checkmk_agent.py?ref={ref}"
UPDATE_RAW_URL = UPDATE_REPO_URL + "/raw/branch/{branch}/opnsense_checkmk_agent.py"
UPDATE_CHECK_INTERVAL = 86400 ## look for a new version once a day
UPDATE_CHECK_RETRY = 3600 ## after an error (no internet, air-gapped) try again after an hour
## own User-Agent: web servers with bad-bot filters block "python-requests/..." with 403
UPDATE_HEADERS = {"User-Agent": f"checkmk-opnsense-agent/{__VERSION__}"}

for _dir in (BASEDIR, VARDIR, LOCALDIR, PLUGINSDIR, SPOOLDIR, TASKDIR):
    if not os.path.exists(_dir):
        try:
            os.mkdir(_dir)
        except:
            pass

os.environ["MK_CONFDIR"] = MK_CONFDIR
os.environ["MK_LIBDIR"] = BASEDIR
os.environ["MK_VARDIR"] = BASEDIR

class object_dict(defaultdict):
    def __getattr__(self,name):
        return self[name] if name in self else ""

def etree_to_dict(t):
    d = {t.tag: {} if t.attrib else None}
    children = list(t)
    if children:
        dd = object_dict(list)
        for dc in map(etree_to_dict, children):
            for k, v in dc.items():
                dd[k].append(v)
        d = {t.tag: {k:v[0] if len(v) == 1 else v for k, v in dd.items()}}
    if t.attrib:
        d[t.tag].update(('@' + k, v) for k, v in t.attrib.items())
    if t.text:
        text = t.text.strip()
        if children or t.attrib:
            if text:
              d[t.tag]['#text'] = text
        else:
            d[t.tag] = text
    return d

def log(message,prio="notice"):
    priority = {
        "crit"      :syslog.LOG_CRIT,
        "err"       :syslog.LOG_ERR,
        "warning"   :syslog.LOG_WARNING,
        "warn"      :syslog.LOG_WARNING,
        "notice"    :syslog.LOG_NOTICE, 
        "info"      :syslog.LOG_NOTICE, 
    }.get(str(prio).lower(),syslog.LOG_DEBUG)
    syslog.openlog(ident="checkmk_agent",logoption=syslog.LOG_PID | syslog.LOG_NDELAY,facility=syslog.LOG_DAEMON)
    syslog.syslog(priority,message)

def pad_pkcs7(message,size=16):
    _pad = size - (len(message) % size)
    if type(message) == str:
        return message + chr(_pad) * _pad
    else:
        return message + bytes([_pad]) * _pad

class NginxConnection(HTTPConnection):
    def __init__(self):
        super().__init__("localhost")
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect("/var/run/nginx_status.sock")

class NginxConnectionPool(HTTPConnectionPool):
    def __init__(self):
        super().__init__("localhost")
    def _new_conn(self):
        return NginxConnection()

class NginxAdapter(HTTPAdapter):
    ## deprecated
    def get_connection(self, url, proxies=None):
        return NginxConnectionPool()
    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
            return NginxConnectionPool()

def client_ip(address):
    ## normalized IPv4/IPv6 address or None if it is none (hostname, network, typo)
    ## the agent listens dual-stack (IPv6 socket), IPv4 clients arrive as ::ffff:192.0.2.10
    try:
        _ip = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return None
    return str(getattr(_ip,"ipv4_mapped",None) or _ip)

CONFIG_OPTIONS = ("port","encrypt","onlyfrom","expire_inventory","skipcheck","skipservice","skipcert","netbird_idle","tenants","localdir","plugindir","spooldir")
RELOADABLE_OPTIONS = ("encrypt","onlyfrom","skipcheck","skipservice","skipcert","netbird_idle","tenants") ## the running daemon applies changes of these

def read_config(path):
    ## {option: value} of the config file, lines "name: value"; other lines and unknown options are logged
    try:
        with open(path,"rt") as _f:
            _lines = _f.read().splitlines()
    except OSError:
        return {}
    _ret = {}
    for _number, _line in enumerate(_lines,1):
        if not _line.strip() or _line.strip().startswith("#"):
            continue
        _match = re.match(r"^\s*(\w+):\s*(.*?)(?:\s+#|$)",_line)
        if not _match:
            ## "skipservice ntpd": a known option without colon is accepted (issue #2)
            _match = re.match(r"^\s*(\w+)\s+(\S.*?)(?:\s+#|$)",_line)
            if _match and _match.group(1).lower() in CONFIG_OPTIONS:
                log(f"{path} line {_number}: colon missing, read as '{_match.group(1)}: {_match.group(2)}'","warning")
            else:
                log(f"{path} line {_number} ignored, expected 'name: value': {_line.strip()}","warning")
                continue
        _key = _match.group(1).lower()
        if _key not in CONFIG_OPTIONS:
            log(f"{path} line {_number}: unknown option '{_match.group(1)}'","warning")
            continue
        _ret[_key] = _match.group(2)
    return _ret

def parse_ip_list(value,option,networks=False):
    ## comma separated addresses (with networks=True also networks like 192.0.2.0/24), normalized;
    ## invalid entries are logged and ignored
    _ret = []
    for _entry in str(value).split(","):
        if not _entry.strip():
            continue
        _ip = client_ip(_entry)
        if not _ip and networks and "/" in _entry:
            try:
                _ip = str(ipaddress.ip_network(_entry.strip(),strict=False))
            except ValueError:
                _ip = None
        if _ip:
            _ret.append(_ip)
        else:
            _allowed = "IPv4/IPv6 addresses and networks" if networks else "IPv4 and IPv6 addresses"
            log(f"{option}: ignoring '{_entry.strip()}', only {_allowed} are allowed","warning")
    return _ret

def ip_allowed(address,allowed):
    ## address (normalized) is one of the addresses or in one of the networks
    if not address:
        return False
    for _entry in allowed:
        if "/" in _entry:
            try:
                if ipaddress.ip_address(address) in ipaddress.ip_network(_entry):
                    return True
            except ValueError:
                continue
        elif _entry == address:
            return True
    return False

def check_pid(pid):
    try:
        os.kill(pid,0)
        return True
    except OSError: ## no permission check currently root
        return False

class checkmk_handler(StreamRequestHandler):
    def handle(self):
        with self.server._mutex:
            try:
                _strmsg = self.server.do_checks(remote_ip=client_ip(self.client_address[0]) or self.client_address[0])
            except Exception as e:
                raise
                _strmsg = str(e).encode("utf-8")
            try:
                self.wfile.write(_strmsg)
            except:
                pass

class checkmk_checker(object):
    skipservice = [] ## OPNsense services that may be stopped (option skipservice), lower case
    skipcert = [] ## certificates (description, common name or refid) without service (option skipcert), lower case
    netbird_idle = "ok" ## state of an idle NetBird peer: ok, warn or crit (option netbird_idle)
    _available_sysctl_list = []
    _available_sysctl_temperature_list = []
    _ipaccess_log = {}
    _certificate_timestamp = 0
    _check_cache = {}
    _datastore_mutex = threading.RLock()
    _datastore = object_dict()

    def encrypt_msg(self,message,password='secretpassword'):
        SALT_LENGTH = 8
        KEY_LENGTH = 32
        IV_LENGTH = 16
        PBKDF2_CYCLES = 10_000
        #SALT = b"Salted__"
        SALT = os.urandom(SALT_LENGTH)
        _backend = crypto_default_backend()
        _kdf_key =  PBKDF2HMAC(
            algorithm = hashes.SHA256(),
            length = KEY_LENGTH + IV_LENGTH,
            salt = SALT,
            iterations = PBKDF2_CYCLES,
            backend = _backend
        ).derive(password.encode("utf-8"))
        _key, _iv = _kdf_key[:KEY_LENGTH],_kdf_key[KEY_LENGTH:]
        _encryptor = Cipher(
            algorithms.AES(_key),
            modes.CBC(_iv),
            backend = _backend
        ).encryptor()
        message = message.encode("utf-8")
        message = pad_pkcs7(message)
        _encrypted_message = _encryptor.update(message) + _encryptor.finalize()
        return pad_pkcs7(b"03",10) + SALT + _encrypted_message

    def decrypt_msg(self,message,password='secretpassword'):
        SALT_LENGTH = 8
        KEY_LENGTH = 32
        IV_LENGTH = 16
        PBKDF2_CYCLES = 10_000
        message = message[10:] # strip header
        SALT = message[:SALT_LENGTH]
        message = message[SALT_LENGTH:]
        _backend = crypto_default_backend()
        _kdf_key =  PBKDF2HMAC(
            algorithm = hashes.SHA256(),
            length = KEY_LENGTH + IV_LENGTH,
            salt = SALT,
            iterations = PBKDF2_CYCLES,
            backend = _backend
        ).derive(password.encode("utf-8"))
        _key, _iv = _kdf_key[:KEY_LENGTH],_kdf_key[KEY_LENGTH:]
        _decryptor = Cipher(
            algorithms.AES(_key),
            modes.CBC(_iv),
            backend = _backend
        ).decryptor()
        _decrypted_message = _decryptor.update(message)
        try:
            return _decrypted_message.decode("utf-8").strip()
        except UnicodeDecodeError:
            return ("invalid key")

    def _expired_lastaccesed(self,remote_ip):
        _now = time.time()
        _lastaccess = self._ipaccess_log.get(remote_ip,0)
        _ret = True
        if _lastaccess + self.expire_inventory > _now:
            _ret = False
        for _ip, _time in self._ipaccess_log.items():
            if _time + self.expire_inventory < _now:
                del self._ipaccess_log[_ip]
        self._ipaccess_log[remote_ip] = _now
        return _ret

    def do_checks(self,debug=False,remote_ip=None,**kwargs):
        self._getosinfo()
        _errors = []
        _failed_sections = []
        _lines = ["<<<check_mk>>>"]
        _lines.append("AgentOS: {os}".format(**self._info))
        _lines.append(f"Version: {__VERSION__}")
        _lines.append("Hostname: {hostname}".format(**self._info))
        ## only tenant data
        if remote_ip in self.tenants.keys():
            _secret = self.tenants.get(remote_ip,None)
            _lines += self.taskrunner.get_data(tenant=remote_ip)[2:] ## without the "CMK Tasks" service of the firewall
            _lines.append("")
            if _secret:
                return self.encrypt_msg("\n".join(_lines),password=_secret)
            return "\n".join(_lines).encode("utf-8")

        if self.onlyfrom:
            _lines.append("OnlyFrom: {0}".format(",".join(self.onlyfrom)))

        _lines.append(f"LocalDirectory: {LOCALDIR}")
        _lines.append(f"PluginsDirectory: {PLUGINSDIR}")
        _lines.append(f"AgentDirectory: {MK_CONFDIR}")
        _lines.append(f"SpoolDirectory: {SPOOLDIR}")

        for _check in dir(self):
            if _check.startswith("check_"):
                _name = _check.split("_",1)[1]
                if _name in self.skipcheck:
                    continue
                try:
                    _lines += getattr(self,_check)()
                except:
                    _failed_sections.append(_name)
                    _errors.append(traceback.format_exc())

        if os.path.isdir(PLUGINSDIR):
            for _plugin_file in glob.glob(f"{PLUGINSDIR}/**",recursive=True):
                if os.path.isfile(_plugin_file) and os.access(_plugin_file,os.X_OK):
                    try:
                        _cachetime = int(_plugin_file.split(os.path.sep)[-2])
                    except:
                        _cachetime = 0
                    try:
                        if _cachetime > 0:
                            _lines.append(self._run_cache_prog(_plugin_file,_cachetime))
                        else:
                            _lines.append(self._run_prog(_plugin_file))
                    except:
                        _errors.append(traceback.format_exc())

        if self._expired_lastaccesed(remote_ip):
            try:
                _lines += self.do_inventory()
            except:
                _errors.append(traceback.format_exc())
            

        _lines.append("<<<local:sep(0)>>>")
        for _check in dir(self):
            if _check.startswith("checklocal_"):
                _name = _check.split("_",1)[1]
                if _name in self.skipcheck:
                    continue
                try:
                    _lines += [self.local_check_line(_line) for _line in getattr(self,_check)()]
                except:
                    _failed_sections.append(_name)
                    _errors.append(traceback.format_exc())

        if os.path.isdir(LOCALDIR):
            for _local_file in glob.glob(f"{LOCALDIR}/**",recursive=True):
                if os.path.isfile(_local_file) and os.access(_local_file,os.X_OK):
                    try:
                        _cachetime = int(_local_file.split(os.path.sep)[-2])
                    except:
                        _cachetime = 0
                    try:
                        if _cachetime > 0:
                            _lines.append(self._run_cache_prog(_local_file,_cachetime))
                        else:
                            _lines.append(self._run_prog(_local_file))
                    except:
                        _errors.append(traceback.format_exc())

        _lines += self._read_spool()

        _lines += self.taskrunner.get_data()
        _lines.append("")
        if debug:
            sys.stdout.write("\n".join(_errors))
            sys.stdout.flush()
        if _failed_sections:
            _lines.append("<<<check_mk>>>")
            _lines.append("FailedPythonPlugins: {0}".format(",".join(_failed_sections)))

        if self.encrypt and not debug:
            return self.encrypt_msg("\n".join(_lines),password=self.encrypt)
        return "\n".join(_lines).encode("utf-8")

    @staticmethod
    def _read_spool(spooldir=None):
        ## spool files as with the Linux agent: a file "600_name" is only delivered for 600s after its last change
        _ret = []
        _now = time.time()
        for _filename in sorted(glob.glob(os.path.join(spooldir or SPOOLDIR,"*"))):
            try:
                _maxage = re.search(r"^(\d+)_",os.path.basename(_filename))
                if _maxage and _now - os.stat(_filename).st_mtime > int(_maxage.group(1)):
                    continue
                with open(_filename) as _f:
                    _ret.append(_f.read())
            except OSError: ## removed meanwhile or a directory
                continue
        return _ret

    @staticmethod
    def local_check_line(line):
        ## service names come from descriptions in config.xml; a quote in them (e.g. "Let's Encrypt") makes Checkmk
        ## report "Invalid data" for the whole line
        _match = re.match(r'^([0-3P]) "(.*?)" (?=\S*=\S*|- )',line)
        if not _match or not re.search(r"['\"]",_match.group(2)):
            return line
        return '{0} "{1}" {2}'.format(_match.group(1),re.sub(r"['\"]","",_match.group(2)),line[_match.end():])

    def do_zabbix_output(self):
        self._getosinfo()
        _regex_convert = re.compile(r"^(?P<status>[0-3P])\s(?P<servicename>\".*?\"|\w+)\s(?P<metrics>[\w=.;|]+| -)\s(?P<details>.*)")
        _json = []
        for _check in dir(self):
            if _check.startswith("checklocal_"):
                _name = _check.split("_",1)[1]
                if _name in self.skipcheck:
                    continue
                try:
                    for _line in getattr(self,_check)():
                        try:
                            _entry = _regex_convert.search(_line).groupdict()
                            _entry["servicename"] = _entry["servicename"].strip('"')
                            _json.append(_entry)
                        except:
                            raise
                except:
                    raise
        return json.dumps(_json)

    def _get_storedata(self,section,key):
        with self._datastore_mutex:
            return self._datastore.get(section,{}).get(key)
    def _set_storedata(self,section,key,value):
        with self._datastore_mutex:
            if section not in self._datastore:
                self._datastore[section] = object_dict()
            self._datastore[section][key] = value

    @staticmethod
    def _read_changelog(path="/usr/local/opnsense/changelog/index.json"):
        ## the changelog is missing until it is fetched the first time (fresh install, air-gapped, own mirror) and
        ## OPNsense 26.7.9 writes a broken one (perl warning inside the JSON, entry without date): both must not stop the agent
        try:
            with open(path,"r") as _f:
                _changelog = json.load(_f)
        except (OSError,ValueError):
            return []
        if type(_changelog) != list:
            return []
        return [_entry for _entry in _changelog if type(_entry) == dict and _entry.get("version") and _entry.get("date")]

    @staticmethod
    def _changelog_key(version):
        ## order of the changelog versions: 26.7.r1 < 26.7.r2 < 26.7 < 26.7.1 < 26.7.10 (revision _3 ignored)
        _key = []
        for _part in str(version).split("_")[0].split("."):
            _rc = re.match(r"^r(\d+)$",_part)
            _key.append(int(_part) if _part.isdigit() else (int(_rc.group(1)) - 1000 if _rc else -2000))
        return _key + [0] * (3 - len(_key))

    def _getosinfo(self):
        _info = json.load(open("/usr/local/opnsense/version/core","r"))
        _changelog = self._read_changelog()
        _config_modified = os.stat("/conf/config.xml").st_mtime
        _latest_versions = {}
        try:
            _default_version = {'series': _info.get("product_series"), 'version': _info.get("product_version"), 'date': time.strftime('%B %d, %Y')}
            ## index.json is not sorted: the newest entry of the series by version, not the last one in the file (#3)
            _series = [_entry for _entry in _changelog if _entry.get("series") == _info.get("product_series")]
            _latest_versions = dict(map(lambda x: (x.get("version"),x),_changelog))
            _latest_firmware = dict(max(_series,key=lambda x: self._changelog_key(x.get("version"))) if _series else _default_version)
            _current_firmware = _latest_versions.get(_info.get("product_version").split("_")[0],_default_version).copy()
            _current_firmware["age"] = int(time.time() - time.mktime(time.strptime(_current_firmware.get("date"),"%B %d, %Y")))
            _current_firmware["version"] = _info.get("product_version")
        except:
            _latest_firmware = {}
            _current_firmware = {"version": _info.get("product_version","unknown")}
        _mayor_upgrade = None
        _package_updates = []
        try:
            _upgrade_json = json.load(open("/tmp/pkg_upgrade.json","r"))
            _upgrade_packages = dict(map(lambda x: (x.get("name"),x),_upgrade_json.get("upgrade_packages")))
            _mayor_upgrade = _upgrade_json.get("upgrade_major_version")
            ## updates of plugins/packages without a new OPNsense version (#84)
            _package_updates = sorted(_name for _name in _upgrade_packages if _name and _name not in ("opnsense","opnsense-business"))
            _opnsense_package = _upgrade_packages.get("opnsense",_upgrade_packages.get("opnsense-business"))
            _current_firmware["version"] = _opnsense_package.get("current_version")
            _new_version = _opnsense_package.get("new_version")
            ## date of the offered version (26.7.9_3 -> 26.7.9); not yet in the changelog: no date instead of a wrong one
            _latest_firmware = dict(_latest_versions.get(str(_new_version).split("_")[0]) or {},version=_new_version)
        except:
            _current_firmware["version"] = _current_firmware["version"].split("_")[0]
            _latest_firmware["version"] = _current_firmware["version"] ## fixme ## no upgradepckg error on opnsense ... no new version
        self._info = {
            "os"                : _info.get("product_name"),
            "os_version"        : _current_firmware.get("version","unknown"),
            "version_age"       : _current_firmware.get("age",0),
            "config_age"        : int(time.time() - _config_modified) ,
            "last_configchange" : time.strftime("%H:%M %d.%m.%Y",time.localtime(_config_modified)),
            "product_series"    : _info.get("product_series"),
            "latest_version"    : (_mayor_upgrade if _mayor_upgrade else _latest_firmware.get("version","unknown")),
            "latest_date"       : _latest_firmware.get("date",""),
            "package_updates"   : _package_updates,
            "hostname"          : self._run_prog("hostname").strip(" \n")
        }
        if os.path.exists("/usr/local/opnsense/version/core.license"):
            self._info["business_expire"] = datetime.strptime(json.load(open("/usr/local/opnsense/version/core.license","r")).get("valid_to","2000-01-01"),"%Y-%m-%d")

    @staticmethod
    def ip2int(ipaddr):
        return struct.unpack("!I",socket.inet_aton(ipaddr))[0]

    @staticmethod
    def int2ip(intaddr):
        return socket.inet_ntoa(struct.pack("!I",intaddr))

    def pidof(self,prog,default=None):
        _allprogs = re.findall(r"([\w.-]+)\s+(\d+)",self._run_prog("ps ax -c -o command,pid"))
        return int(dict(_allprogs).get(prog,default))

    def _config_reader(self,config=""):
        _config = ELementTree.parse("/conf/config.xml")
        _root = _config.getroot()
        return etree_to_dict(_root).get("opnsense",{})

    @staticmethod
    def get_common_name(certrdn):
        try:
            return next(filter(lambda x: x.oid == x509.oid.NameOID.COMMON_NAME,certrdn)).value.strip()
        except:
            return str(certrdn)

    def _certificate_parser(self):
        self._certificate_timestamp = time.time()
        self._certificate_store = {}
        for _cert in self._as_list(self._config_reader().get("cert")): ## none, one (dict) or several
            try:
                _certpem = base64.b64decode(_cert.get("crt"))
                _x509cert = x509.load_pem_x509_certificate(_certpem,crypto_default_backend())
                _cert["not_valid_before"]   = _x509cert.not_valid_before_utc.timestamp()
                _cert["not_valid_after"]    = _x509cert.not_valid_after_utc.timestamp()
                _cert["serial"]             = _x509cert.serial_number
                _cert["common_name"]        = self.get_common_name(_x509cert.subject)
                _cert["issuer"]             = self.get_common_name(_x509cert.issuer)
            except:
                pass
            self._certificate_store[_cert.get("refid")] = _cert
            
    def _get_certificate(self,refid):
        if time.time() - self._certificate_timestamp > 3600:
            self._certificate_parser()
        return self._certificate_store.get(refid)

    def _get_certificate_by_cn(self,cn,caref=None):
        if time.time() - self._certificate_timestamp > 3600:
            self._certificate_parser()
        if caref:
            _ret = filter(lambda x: x.get("common_name") == cn and x.get("caref") == caref,self._certificate_store.values())
        else:
            _ret = filter(lambda x: x.get("common_name") == cn,self._certificate_store.values())
        try:
            return next(_ret)
        except StopIteration:
            return {}

    def get_opnsense_ipaddr(self):
        try:
            _ret = {}
            for _if,_ip,_mask in re.findall(r"^([\w_]+):\sflags=(?:8943|8051|8043|8863).*?inet\s([\d.]+)\snetmask\s0x([a-f0-9]+)",self._run_prog("ifconfig"),re.DOTALL | re.M):
                _ret[_if] = "{0}/{1}".format(_ip,str(bin(int(_mask,16))).count("1"))
            return _ret
        except:
            return {}

    def get_opnsense_interfaces(self):
        _ifs = {}
        for _name,_interface in (self._config_reader().get("interfaces") or {}).items(): ## <interfaces/> is None
            if type(_interface) != dict or _interface.get("enable") != "1":
                continue
            _desc = _interface.get("descr")
            _ifs[_interface.get("if","_")] = _desc if _desc else _name.upper()

        try: 
            _wgserver = self._config_reader().get("OPNsense").get("wireguard").get("server").get("servers").get("server")
            if type(_wgserver) == dict:
                _wgserver = [_wgserver]
            _ifs.update(
                dict(
                    map(
                        lambda x: ("wg{}".format(x.get("instance")),"Wireguard_{}".format(x.get("name").strip().replace(" ","_"))),
                        _wgserver
                    )
                )
            )
        except:
            pass

        try:
            _laggs = self._config_reader().get("laggs").get("lagg")
            if type(_laggs) == dict:
                _laggs = [_laggs]
            _ifs.update({
                l['laggif']: l['laggif']
                for l in _laggs
                if l['laggif'] not in _ifs
            })
            _ifs.update({
                m: f"{l['laggif']}_{m}"
                for l in _laggs
                for m in l['members'].split(',')
                if m not in _ifs
            })
        except:
            pass
        return _ifs

    def checklocal_firmware(self):
        _info = dict(self._info)
        _packages = _info.get("package_updates") or []
        _info["package_count"] = len(_packages)
        _info["packages"] = ", ".join(_packages[:10]) + (", ..." if len(_packages) > 10 else "")
        if _info.get("os_version") != _info.get("latest_version"):
            _info["latest_date"] = f" {_info['latest_date']}" if _info.get("latest_date") else ""
            return ["1 Firmware update_available=1|last_updated={version_age:.0f}|apply_finish_time={config_age:.0f}|package_updates={package_count} Version {os_version} ({latest_version} available{latest_date}) Config changed: {last_configchange}".format(**_info)]
        if _packages: ## plugins/packages only, no new OPNsense version (#84)
            return ["1 Firmware update_available=1|last_updated={version_age:.0f}|apply_finish_time={config_age:.0f}|package_updates={package_count} Version {os_version}, {package_count} package updates: {packages} Config changed: {last_configchange}".format(**_info)]
        return ["0 Firmware update_available=0|last_updated={version_age:.0f}|apply_finish_time={config_age:.0f}|package_updates=0 Version {os_version}  Config changed: {last_configchange}".format(**_info)]

    def checklocal_business(self):
        if self._info.get("business_expire"):
            _days = (self._info.get("business_expire") - datetime.now()).days
            _date = self._info.get("business_expire").strftime("%d.%m.%Y")
            return [f'P "Business Licence" expiredays={_days};60:;30:; Licence Expire: {_date}']
        return []

    @staticmethod
    def _version_tuple(version):
        return tuple(int(_part) for _part in re.findall(r"\d+",str(version)))

    @staticmethod
    def _fetch_agent_version(branch):
        ## only the head of the file is read, __VERSION__ is in the first lines
        _req = requests.get(UPDATE_RAW_URL.format(branch=branch),headers=UPDATE_HEADERS,stream=True,timeout=5)
        try:
            if _req.status_code != 200:
                raise ValueError(f"HTTP {_req.status_code}")
            _head = b""
            for _chunk in _req.iter_content(chunk_size=4096):
                _head += _chunk
                _match = re.search(rb"^__VERSION__\s*=\s*\"([0-9.]+)\"",_head,re.M)
                if _match:
                    return _match.group(1).decode("ascii")
                if len(_head) > 65536:
                    break
            raise ValueError("no version found")
        finally:
            _req.close()

    def _auto_update_text(self):
        ## cron job of --install-cron (System > Settings > Cron): only information, no influence on the state
        _cron = (self._config_reader().get("OPNsense") or {}).get("cron") or {}
        _jobs = [_j for _j in self._as_list((_cron.get("jobs") or {}).get("job")) if _j.get("command") == CRON_COMMAND]
        if not _jobs:
            return "auto update off"
        _enabled = [_j for _j in _jobs if _j.get("enabled") == "1"]
        if not _enabled:
            return "auto update off (cron job disabled)"
        _days = ("Sun","Mon","Tue","Wed","Thu","Fri","Sat","Sun")
        _texts = []
        for _job in _enabled:
            _m, _h, _d, _mo, _w = ((_job.get(_k) or "*").strip() for _k in ("minutes","hours","days","months","weekdays"))
            if _m.isdigit() and _h.isdigit() and _d == "*" and _mo == "*" and (_w == "*" or re.fullmatch(r"[0-7](,[0-7])*",_w)):
                _time = f"{int(_h):02d}:{int(_m):02d}"
                _when = f"daily {_time}" if _w == "*" else "{0} {1}".format(",".join(_days[int(_x)] for _x in _w.split(",")),_time)
            else:
                _when = f"cron {_m} {_h} {_d} {_mo} {_w}"
            _texts.append(f"{_when} ({_job.get('parameters') or 'main'})")
        _text = "auto update " + ", ".join(_texts)
        if not os.path.exists(CRON_ACTION_FILE):
            _text += ", but the configd action is missing - run --install-cron again"
        return _text

    def checklocal_agentupdate(self):
        _line = self._agentupdate_line()
        if is_installed_agent():
            ## a second agent file starts at boot instead of this one (alphabetical order) and is never updated
            _old = find_old_agents()
            if not _old:
                return [_line]
            _files = ", ".join(f"{os.path.basename(_path)} ({_version})" for _path,_version in _old)
            _problem = f"old agent in {SYSHOOK_START_DIR}: {_files}, starts at boot instead of this one; --update or --start removes it"
        elif os.path.dirname(os.path.realpath(SCRIPTPATH)) == os.path.realpath(SYSHOOK_START_DIR):
            _problem = (f"agent runs as {os.path.basename(SCRIPTPATH)}, installed name is {os.path.basename(AGENT_PATH)}; "
                        f"install it as {AGENT_PATH}, its --update removes the other files")
        else: ## a copy elsewhere, e.g. /tmp for tests
            return [_line]
        return [f"{max(int(_line[0]),1)}{_line[1:]} - {_problem}"]

    def _agentupdate_line(self):
        _now = time.time()
        _cache = self._get_storedata("agentupdate","versions") or {}
        if _now - _cache.get("checked",0) > (UPDATE_CHECK_INTERVAL if not _cache.get("error") else UPDATE_CHECK_RETRY):
            _cache = dict(_cache,checked=_now,error="")
            for _branch in ("main","testing"):
                try:
                    _cache[_branch] = self._fetch_agent_version(_branch)
                except Exception as e:
                    if _branch == "main":
                        _cache["error"] = str(e)[:100] or type(e).__name__
            self._set_storedata("agentupdate","versions",_cache)

        _current = self._version_tuple(__VERSION__)
        _release, _testing = _cache.get("main"), _cache.get("testing")
        _versions = f"release {_release}" + (f", testing {_testing}" if _testing else "")
        _auto = self._auto_update_text()
        if not _release:
            return f'0 "Checkmk Agent Update" update_available=0 Version {__VERSION__}, update check not possible: {_cache.get("error")}, {_auto}'
        _note = (f" (last check failed: {_cache.get('error')})" if _cache.get("error") else "") + f", {_auto}"
        if _current < self._version_tuple(_release):
            return f'1 "Checkmk Agent Update" update_available=1 Version {__VERSION__}, update to {_release} available ({_versions}){_note}'
        if _testing and self._version_tuple(_release) < _current < self._version_tuple(_testing):
            return f'1 "Checkmk Agent Update" update_available=1 Version {__VERSION__} (testing), update to testing {_testing} available ({_versions}){_note}'
        _kind = " (testing)" if _current > self._version_tuple(_release) else ""
        return f'0 "Checkmk Agent Update" update_available=0 Version {__VERSION__}{_kind} is up to date ({_versions}){_note}'

    def check_label(self):
        _ret = ["<<<labels:sep(0)>>>"]
        _dmsg = self._run_prog("dmesg",timeout=10)
        if _dmsg.lower().find("hypervisor:") > -1:
            _ret.append('{"cmk/device_type":"vm"}')
        return _ret

    def check_net(self):
        _now = int(time.time())
        _opnsense_ifs = self.get_opnsense_interfaces()
        _ret = ["<<<statgrab_net>>>"]
        _interface_data = []
        _interface_data = self._run_prog("/usr/bin/netstat -i -b -d -n -W -f link").split("\n")
        _header = _interface_data[0].lower()
        _header = _header.replace("pkts","packets").replace("coll","collisions").replace("errs","errors").replace("ibytes","rx").replace("obytes","tx")
        _header = _header.split()
        _interface_stats = dict(
            map(
                lambda x: (x.get("name"),x),
                [
                    dict(zip(_header,_ifdata.split()))
                    for _ifdata in _interface_data[1:] if _ifdata
                ]
            )
        )

        _ifconfig_out = self._run_prog("ifconfig -m -v -f inet:cidr,inet6:cidr")
        _ifconfig_out += "END" ## fix regex
        self._all_interfaces = object_dict()
        self._carp_interfaces = object_dict()
        for _interface, _data in re.findall(r"^(?P<iface>[\w.]+):\s(?P<data>.*?(?=^\w))",_ifconfig_out,re.DOTALL | re.MULTILINE):
            _interface_dict = object_dict()
            _interface_dict.update(_interface_stats.get(_interface,{}))
            _interface_dict["interface_name"] = _opnsense_ifs.get(_interface,_interface)
            _interface_dict["up"] = "false"
            #if _interface.startswith("vmx"): ## vmware fix 10GBe (as OS Support)
            #    _interface_dict["speed"] = "10000"
            _interface_dict["systime"] = _now
            for _key, _val in re.findall(r"^\s*(\w+)[:\s=]+(.*?)(?!\n\t\t)$",_data,re.DOTALL | re.MULTILINE):
                if _key == "description":
                    _interface_dict["interface_name"] = re.sub(r"_\((lan|wan|opt\d+)\)$","",_val.strip().replace(" ","_"))
                if _key == "groups":
                    _interface_dict["groups"] = _val.strip().split()
                if _key == "ether":
                    _interface_dict["phys_address"] = _val.strip()
                if _key == "status" and _val.strip() == "active":
                    _interface_dict["up"] = "true"
                if _interface.startswith("wg") and _interface_dict.get("flags",0) & 0x01:
                    _interface_dict["up"] = "true"
                if _key == "flags":
                    _interface_dict["flags"] = int(re.findall(r"^[a-f\d]+",_val)[0],16)
                    ## hack pppoe no status active or pppd pid
                    if _interface.lower().startswith("pppoe") and _interface_dict["flags"] & 0x10 and  _interface_dict["flags"] & 0x1: 
                        _interface_dict["up"] = "true"
                    ## http://web.mit.edu/freebsd/head/sys/net/if.h
                    ## 0x1 UP
                    ## 0x2 BROADCAST
                    ## 0x8 LOOPBACK
                    ## 0x10 POINTTOPOINT
                    ## 0x40 RUNNING
                    ## 0x100 PROMISC
                    ## 0x800 SIMPLEX
                    ## 0x8000 MULTICAST
                if _key == "media":
                    _match = re.search(r"\((?P<speed>\d+G?)[Bb]ase(?:.*?<(?P<duplex>.*?)>)?",_val)
                    if _match:
                        _interface_dict["speed"] = _match.group("speed").replace("G","000")
                        _interface_dict["duplex"] = _match.group("duplex")
                if _key == "inet":
                    _match = re.search(r"^(?P<ipaddr>[\d.]+)\/(?P<cidr>\d+).*?(?:vhid\s(?P<vhid>\d+)|$)",_val,re.M)
                    if _match:
                        _cidr = _match.group("cidr")
                        _ipaddr = _match.group("ipaddr")
                        _vhid = _match.group("vhid")
                        if not _vhid:
                            _interface_dict["cidr"] = _cidr ## cidr wenn kein vhid
                        ## fixme ipaddr dict / vhid dict
                if _key == "inet6":
                    _match = re.search(r"^(?P<ipaddr>[0-9a-f:]+)\/(?P<prefix>\d+).*?(?:vhid\s(?P<vhid>\d+)|$)",_val,re.M)
                    if _match:
                        _ipaddr = _match.group("ipaddr")
                        _prefix = _match.group("prefix")
                        _vhid = _match.group("vhid")
                        if not _vhid:
                            _interface_dict["prefix"] = _prefix
                        ## fixme ipaddr dict / vhid dict
                if _key == "carp":
                    _match = re.search(r"(?P<status>MASTER|BACKUP)\svhid\s(?P<vhid>\d+)\sadvbase\s(?P<base>\d+)\sadvskew\s(?P<skew>\d+)",_val,re.M)
                    if _match:
                        _carpstatus = _match.group("status")
                        _vhid = _match.group("vhid")
                        self._carp_interfaces[_vhid] = (_interface,_carpstatus)
                        _advbase = _match.group("base")
                        _advskew = _match.group("skew")
                        ## fixme vhid dict
                if _key == "id":
                    _match = re.search(r"priority\s(\d+)",_val)
                    if _match:
                        _interface_dict["bridge_prio"] = _match.group(1)
                if _key == "member":
                    _member = _interface_dict.get("member",[])
                    _member.append(_val.split()[0])
                    _interface_dict["member"] = _member
                if _key == "Opened":
                    try:
                        _pid = int(_val.split(" ")[-1])
                        if check_pid(_pid):
                            _interface_dict["up"] = "true"
                    except ValueError:
                        pass

            _flags = _interface_dict.get("flags")
            if _flags and (_flags & 0x2 or _flags & 0x10 or _flags & 0x80): ## nur broadcast oder ptp .. und noarp
                self._all_interfaces[_interface] = _interface_dict
            else:
                continue
            #if re.search("^[*]?(pflog|pfsync|lo)\d?",_interface):
            #    continue
            if not _opnsense_ifs.get(_interface):
                continue
            for _key,_val in _interface_dict.items():
                if _key in ("mtu","ipackets","ierrors","idrop","rx","opackets","oerrors","tx","collisions","drop","interface_name","up","systime","phys_address","speed","duplex"):
                    if type(_val) in (str,int,float):
                        _sanitized_interface = _interface.replace(".","_")
                        _ret.append(f"{_sanitized_interface}.{_key} {_val}")

        return _ret

    @staticmethod
    def _get_opnsense_services():
        ## [(name, description, running), ...] as shown under System > Diagnostics > Services
        _phpcode = '<?php require_once("config.inc");require_once("system.inc"); require_once("plugins.inc"); require_once("util.inc"); foreach(plugins_services() as $_service) { printf("%s;%s;%s\n",$_service["name"],$_service["description"],service_status($_service));} ?>'
        _proc = subprocess.Popen(["php"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,encoding="utf-8")
        _data,_ = _proc.communicate(input=_phpcode,timeout=15)
        _services = []
        for _line in _data.strip().split("\n"):
            _fields = _line.split(";")
            if len(_fields) >= 3:
                _services.append((_fields[0],_fields[1],_fields[2].strip() == "1"))
        return _services

    def checklocal_services(self):
        ## services in skipservice (name or description) may be stopped on purpose (idea from PR #70)
        _services = self._get_opnsense_services()
        _skipped = lambda x: x[0].lower() in self.skipservice or x[1].lower() in self.skipservice
        _num_running = len([_s for _s in _services if _s[2]])
        _stopped = [_s[1] for _s in _services if not _s[2] and not _skipped(_s)]
        _stopped_skipped = [_s[1] for _s in _services if not _s[2] and _skipped(_s)]
        _note = " (stopped, ignored: {0})".format(", ".join(_stopped_skipped)) if _stopped_skipped else ""
        if _stopped:
            return [f"2 Services running_services={_num_running:.0f}|stopped_service={len(_stopped):.0f} Services: {', '.join(_stopped)} not running{_note}"]
        return [f"0 Services running_services={_num_running:.0f}|stopped_service=0 All Services running{_note}"]

    def checklocal_carpstatus(self):
        _ret = []
        _virtual = self._config_reader().get("virtualip")
        if not _virtual:
            return []
        _virtual = _virtual.get("vip")
        if not _virtual:
            return []
        if type(_virtual) != list:
            _virtual = [_virtual]
        _carp_demotion = self._run_prog("sysctl net.inet.carp.demotion").split(" ")[1].strip()
        for _vip in _virtual:
            if _vip.get("mode") != "carp":
                continue
            _vhid = _vip.get("vhid")
            _ipaddr = _vip.get("subnet")
            _interface, _carpstatus = self._carp_interfaces.get(_vhid,(None,None))
            _carpstatus_num = 1 if _carpstatus == "MASTER" else 0
            _interface_name = self._all_interfaces.get(_interface,{}).get("interface_name",_interface)
            ## the node with advskew below 50 is expected to be MASTER, the other one BACKUP (#48)
            try:
                _advskew = int(_vip.get("advskew") or 0)
            except ValueError:
                _advskew = 0
            _expected = "MASTER" if _advskew < 50 else "BACKUP"
            _status = 0 if _carpstatus == _expected else 1
            if not _interface:
                continue
            _note = "" if _status == 0 else f", expected {_expected} (advskew {_advskew} {'<' if _advskew < 50 else '>='} 50)"
            _ret.append(f"{_status} \"CARP: {_interface_name}@{_vhid}\" master={_carpstatus_num} {_carpstatus} {_ipaddr} ({_interface}) demotion:{_carp_demotion} advskew:{_advskew}{_note}")
        return _ret

    def _carp_states(self):
        ## {(real interface, vhid): MASTER|BACKUP|INIT} from ifconfig, independent of check_net (skipcheck net)
        _ret = {}
        for _interface, _data in re.findall(r"^([\w.]+):\s(.*?)(?=^[\w.]+:\s|\Z)",self._run_prog("ifconfig -a"),re.DOTALL | re.M):
            for _state, _vhid in re.findall(r"^\s+carp:\s(\w+)\svhid\s(\d+)",_data,re.M):
                _ret[(_interface,_vhid)] = _state
        return _ret

    def _carp_inactive_vips(self):
        ## CARP VIPs that are not MASTER on this node: {reference: text}; references are what tunnels use to bind to a VIP:
        ## uuid (OpenVPN instance carp_depend_on), "<if>_vip<vhid>" (legacy), "_vip<uuid>", the address itself
        _ret = {}
        _config = self._config_reader()
        _vips = self._as_list((_config.get("virtualip") or {}).get("vip"))
        if not any(_vip.get("mode") == "carp" for _vip in _vips):
            return _ret
        _interfaces = _config.get("interfaces") or {}
        _states = self._carp_states()
        for _vip in _vips:
            if _vip.get("mode") != "carp":
                continue
            _vhid = _vip.get("vhid")
            _real = (_interfaces.get(_vip.get("interface")) or {}).get("if")
            _state = _states.get((_real,_vhid)) or next((_st for (_if,_vh), _st in _states.items() if _vh == _vhid),"INIT")
            if _state == "MASTER":
                continue
            _text = f"CARP {_state} on {_vip.get('subnet')} (vhid {_vhid})"
            for _reference in (_vip.get("@uuid"),_vip.get("uniqid"),f"{_vip.get('interface')}_vip{_vhid}",f"_vip{_vip.get('@uuid')}",f"_vip{_vip.get('uniqid')}",_vip.get("subnet")):
                if _reference and not _reference.endswith("None"):
                    _ret[_reference] = _text
        return _ret

    @staticmethod
    def _carp_inactive_line(line,inactive_vips,*references):
        ## a tunnel bound to a CARP VIP that is not MASTER here cannot be up on this node: OK with a note (#76)
        _note = next((inactive_vips[_ref] for _ref in references if _ref and _ref in inactive_vips),None)
        if not _note or line.startswith("0 "):
            return line
        _name_end = line.index('" ',2) + 2
        _metrics, _, _text = line[_name_end:].partition(" ")
        return f"0 {line[2:_name_end]}{_metrics} {_note}, tunnel only runs on the master: {_text}"

    def check_dhcp(self):
        _pools = set()
        _leases = set()
        _pools.update(self._isc_dhcp_pools())
        _leases.update(self._isc_active_leases4())
        if self._kea_dhcp4_enabled():
            _pools.update(self._kea_config_pools())
            _leases.update(self._kea_active_leases4())
        _dnsmasq_pools = self._dnsmasq_pools()
        if _dnsmasq_pools:
            _pools.update(_dnsmasq_pools)
            _leases.update(self._dnsmasq_active_leases4())

        if not _pools and not _leases:
            return []

        _pid = -1
        for _program in ("dhcpd","kea-dhcp4","dnsmasq"):
            _pid = self.pidof(_program,-1)
            if _pid > -1:
                break
        _ret = ["<<<isc_dhcpd>>>"]
        _ret.append("[general]\nPID: {0}".format(_pid))
        _ret.append("[pools]")
        for _start, _end in sorted(_pools,key=lambda x: int(ipaddress.IPv4Address(x[0]))):
            _ret.append("{0}\t{1}".format(_start,_end))
        _ret.append("[leases]")
        for _ipaddr in sorted(_leases,key=lambda x: int(ipaddress.IPv4Address(x))):
            _ret.append(_ipaddr)
        return _ret

    def _isc_dhcp_pools(self):
        _ret = []
        _dhcp = self._config_reader().get("dhcpd")
        if type(_dhcp) != dict:
            return _ret
        for _dhcpsetting in _dhcp.values():
            if type(_dhcpsetting) != dict or _dhcpsetting.get("enable") != "1":
                continue
            _range = _dhcpsetting.get("range",{"from":"127.0.0.2","to":"127.0.0.2"})
            if _range.get("from") and _range.get("to"):
                _ret.append((_range.get("from"),_range.get("to")))
            _pools = _dhcpsetting.get("pool")
            if not _pools:
                continue
            if type(_pools) != list:
                _pools = [_pools]
            for _pool in _pools:
                _range = _pool.get("range",{"from":"127.0.0.2","to":"127.0.0.2"})
                if _range.get("from") and _range.get("to"):
                    _ret.append((_range.get("from"),_range.get("to")))
        return _ret

    def _isc_active_leases4(self):
        if not os.path.exists("/var/dhcpd/var/db/dhcpd.leases"):
            return []
        _dhcpleases = open("/var/dhcpd/var/db/dhcpd.leases","r").read()
        return re.findall(r"lease\s(?P<ipaddr>[0-9.]+)\s\{.*?.\n\s+binding state\sactive.*?\}",_dhcpleases,re.DOTALL)

    @staticmethod
    def _kea_pool_range(pool):
        if type(pool) == str:
            _pool = pool.strip()
        elif type(pool) == dict:
            _pool = str(pool.get("pool","")).strip()
        else:
            return None
        if not _pool:
            return None
        if "/" in _pool:
            try:
                _network = ipaddress.ip_network(_pool,strict=False)
                _hosts = list(_network.hosts())
                if _hosts:
                    return str(_hosts[0]),str(_hosts[-1])
                return str(_network.network_address),str(_network.broadcast_address)
            except:
                return None
        _pool = re.sub(r"\s+", "",_pool)
        if "-" in _pool:
            _start, _end = _pool.split("-",1)
            return _start,_end
        return None

    def _kea_config_pools(self,config_file="/usr/local/etc/kea/kea-dhcp4.conf"):
        _ret = []
        try:
            _kea_config = json.load(open(config_file,"r"))
        except:
            return _ret
        _subnets = _kea_config.get("Dhcp4",{}).get("subnet4",[])
        if type(_subnets) != list:
            _subnets = [_subnets]
        for _subnet in _subnets:
            for _pool in _subnet.get("pools",[]):
                _range = self._kea_pool_range(_pool)
                if _range:
                    _ret.append(_range)
        return _ret

    def _dnsmasq_pools(self):
        ## IPv4 ranges of Services > Dnsmasq DNS & DHCP > DHCP ranges (default DHCP server of new installations)
        _dnsmasq = self._config_reader().get("dnsmasq") or {}
        if _dnsmasq.get("enable") != "1":
            return []
        _ret = []
        for _range in self._as_list(_dnsmasq.get("dhcp_ranges")):
            try:
                _start = ipaddress.IPv4Address((_range.get("start_addr") or "").strip())
                _end = ipaddress.IPv4Address((_range.get("end_addr") or "").strip())
            except ValueError:
                continue ## IPv6 / router advertisements
            _ret.append((str(_start),str(_end)))
        return _ret

    def _dnsmasq_active_leases4(self,lease_file="/var/db/dnsmasq.leases"):
        ## "<expiry> <mac> <ip> <hostname> <client-id>", expiry 0 = infinite; IPv6 leases and the duid line are skipped
        _ret = []
        _now = int(time.time())
        try:
            with open(lease_file,"r") as _f:
                _lines = _f.read().splitlines()
        except OSError:
            return _ret
        for _line in _lines:
            _fields = _line.split()
            if len(_fields) < 3 or not _fields[0].isdigit():
                continue
            try:
                ipaddress.IPv4Address(_fields[2])
            except ValueError:
                continue
            if int(_fields[0]) == 0 or int(_fields[0]) > _now:
                _ret.append(_fields[2])
        return _ret

    def _kea_dhcp4_enabled(self):
        ## a disabled kea keeps its old or sample config (with // comments), so ask config.xml
        try:
            return self._config_reader().get("OPNsense",{}).get("Kea",{}).get("dhcp4",{}).get("general",{}).get("enabled") == "1"
        except AttributeError:
            return False

    @staticmethod
    def _kea_lease_files(lease_file="/var/db/kea/kea-leases4.csv"):
        ## oldest first: kea appends changes, the last line of an address wins (memfile, LFC files)
        _order = {".completed": 0, ".2": 1, ".1": 2, "": 3}
        _files = []
        for _file in glob.glob(lease_file + "*"):
            _suffix = _file[len(lease_file):]
            if _suffix in _order:
                _files.append((_order[_suffix],_file))
        return [_file for _, _file in sorted(_files)]

    def _kea_active_leases4(self):
        _leases = {}
        _now = int(time.time())
        for _lease_file in self._kea_lease_files():
            try:
                with open(_lease_file,"r",newline="") as _csv_file:
                    for _lease in csv.DictReader(_csv_file):
                        _ipaddr = _lease.get("address")
                        if not _ipaddr:
                            continue
                        try:
                            _state = int(_lease.get("state","0") or 0)
                            _expire = int(_lease.get("expire","0") or 0)
                        except ValueError:
                            continue
                        ## state 0 = default (1 declined, 2 expired-reclaimed); a released lease has expire <= now
                        _leases[_ipaddr] = _state == 0 and (_expire == 0 or _expire > _now)
            except OSError:
                pass
        return [_ipaddr for _ipaddr, _active in _leases.items() if _active]

    def check_squid(self):
        _squid_config = self._config_reader().get("OPNsense",{}).get("proxy",{})
        if _squid_config.get("general",{}).get("enabled") != "1":
            return []
        _ret = ["<<<squid>>>"]
        _port = _squid_config.get("forward",{}).get("port","3128")
        try:
            _response = requests.get(f"http://127.0.0.1:{_port}/squid-internal-mgr/5min",timeout=0.2)
            if _response.status_code == 200:
                _ret += _response.text.split("\n")
        except:
            pass
        return _ret

    def checklocal_pkgaudit(self):
        try:
            _data = json.loads(self._run_cache_prog("pkg audit -F --raw=json-compact -q",cachetime=360,ignore_error=True))
            _vulns = _data.get("pkg_count",0)
            if _vulns > 0:
                _packages = ", ".join(_data.get("packages",{}).keys())
                return [f"1 Audit issues={_vulns} Pkg: {_packages} vulnerable"]
            raise
        except:
            pass
        return ["0 Audit issues=0 OK"]

    @staticmethod
    def _read_from_openvpnsocket(vpnsocket,cmd):
        _sock = socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        try:
            _sock.connect(vpnsocket)
            assert (_sock.recv(4096).decode("utf-8")).startswith(">INFO")
            cmd = cmd.strip() + "\n"
            _sock.send(cmd.encode("utf-8"))
            _data = ""
            while True:
                _socket_data = _sock.recv(4096).decode("utf-8")
                _data += _socket_data
                if _data.strip().endswith("END") or _data.strip().startswith("SUCCESS:") or _data.strip().startswith("ERROR:"):
                    break
            return _data
        finally:
            if _sock:
                _sock.send("quit\n".encode("utf-8"))
            _sock.close()
            _sock = None
        return ""

    def _get_traffic(self,modul,interface,totalbytesin,totalbytesout):
        _hist_data = self._get_storedata(modul,interface)
        _slot = int(time.time())
        _slot -= _slot%60
        _hist_slot = 0
        _traffic_in = _traffic_out = 0
        if _hist_data:
            _hist_slot,_hist_bytesin, _hist_bytesout = _hist_data
            _traffic_in = int(totalbytesin -_hist_bytesin) / max(1,_slot - _hist_slot)
            _traffic_out = int(totalbytesout - _hist_bytesout) /  max(1,_slot - _hist_slot)
        if _hist_slot != _slot:
            self._set_storedata(modul,interface,(_slot,totalbytesin,totalbytesout))
        return max(0,_traffic_in),max(0,_traffic_out)

    @staticmethod
    def _get_dpinger_gateway(gateway):
        _path = "/var/run/dpinger_{0}.sock".format(gateway)
        if os.path.exists(_path):
            _sock = socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            try:
                _sock.connect(_path)
                _data = _sock.recv(1024).decode("utf-8").strip()
                _name, _rtt, _rttsd, _loss = re.findall(r"(\S+)\s(\d+)\s(\d+)\s(\d+)$",_data)[0]
                assert _name.strip() == gateway
                return int(_rtt)/1_000_000.0,int(_rttsd)/1_000_000.0, int(_loss)
            except:
                raise
        return -1,-1,-1

    def checklocal_gateway(self):
        _ret = []
        _gateways = self._config_reader().get("OPNsense",{}).get("Gateways")
        if not _gateways:
            _gateways = self._config_reader().get("gateways")
            if not _gateways:
                return []
        _gateway_items = _gateways.get("gateway_item",[])
        if type(_gateway_items) != list:
            _gateway_items = [_gateway_items] if _gateway_items else []
        _interfaces = self._config_reader().get("interfaces") or {}
        _ipaddresses = self.get_opnsense_ipaddr()
        for _gateway in _gateway_items:
            if type(_gateway.get("descr")) != str:
                _gateway["descr"] = _gateway.get("name")
            if _gateway.get("monitor_disable") == "1" or _gateway.get("disabled") == "1":
                continue
            _interface = _interfaces.get(_gateway.get("interface"),{})
            _gateway["realinterface"] = _interface.get("if")
            if _gateway.get("ipprotocol") == "inet":
                _gateway["ipaddr"] = _ipaddresses.get(_interface.get("if"))
            else:
                _gateway["ipaddr"] = ""
            _gateway["rtt"], _gateway["rttsd"], _gateway["loss"] = self._get_dpinger_gateway(_gateway.get("name"))
            _gateway["status"] = 0
            if _gateway.get("loss") > 0 or _gateway.get("rtt") > 100:
                _gateway["status"] = 1
            if _gateway.get("loss") > 90 or _gateway.get("loss") == -1:
                _gateway["status"] = 2

            _ret.append("{status} \"Gateway {descr}\" rtt={rtt}|rttsd={rttsd}|loss={loss} Gateway on Interface: {realinterface} {gateway}".format(**_gateway))
        return _ret

    def _openvpn_tunnels(self):
        ## legacy servers/clients (<openvpn>, plugin os-openvpn-legacy since 26.1) and instances (since 23.7), normalized
        _ret = []
        _config = self._config_reader()
        _legacy = _config.get("openvpn")
        if type(_legacy) == dict:
            for _type in ("server","client"):
                _entries = _legacy.get(f"openvpn-{_type}")
                if type(_entries) == dict:
                    _entries = [_entries]
                if type(_entries) != list:
                    continue
                for _entry in _entries:
                    if type(_entry) != dict or _entry.get("disable") == "1":
                        continue
                    _ret.append({
                        "type"           : _type,
                        "p2p"            : _type == "client" or _entry.get("mode") in ("p2p_shared_key","p2p_tls"),
                        "description"    : _entry.get("description"),
                        "protocol"       : _entry.get("protocol") or "",
                        "local_port"     : _entry.get("local_port") or "",
                        "tunnel_network" : _entry.get("tunnel_network"),
                        "subnet"         : _entry.get("topology_subnet") == "yes",
                        "maxclients"     : _entry.get("maxclients"),
                        "certref"        : _entry.get("certref"),
                        "carp"           : [_entry.get("interface"),_entry.get("local_addr")],
                        "socket"         : "/var/etc/openvpn/{0}{1}.sock".format(_type,_entry.get("vpnid")),
                    })
        _ovpn = (_config.get("OPNsense") or {}).get("OpenVPN")
        _instances = _ovpn.get("Instances") if type(_ovpn) == dict else None
        _instances = _instances.get("Instance") if type(_instances) == dict else None
        if type(_instances) == dict:
            _instances = [_instances]
        for _entry in _instances if type(_instances) == list else []:
            if type(_entry) != dict or _entry.get("enabled") != "1":
                continue
            _ret.append({
                "type"           : "client" if _entry.get("role") == "client" else "server",
                "p2p"            : _entry.get("role") == "client",
                "description"    : _entry.get("description"),
                "protocol"       : _entry.get("proto") or "",
                "local_port"     : _entry.get("port") or "",
                "tunnel_network" : _entry.get("server"),
                "subnet"         : _entry.get("topology") == "subnet",
                "maxclients"     : _entry.get("maxclients"),
                "certref"        : _entry.get("cert"),
                "carp"           : [_entry.get("carp_depend_on"),_entry.get("local")],
                "socket"         : "/var/etc/openvpn/instance-{0}.sock".format(_entry.get("@uuid")),
            })
        for _tunnel in _ret:
            _description = _tunnel.pop("description")
            _tunnel["name"] = _description.strip() if type(_description) == str and _description.strip() else "OpenVPN_{protocol}_{local_port}".format(**_tunnel)
        return _ret

    @staticmethod
    def _openvpn_maxclients(tunnel):
        if tunnel.get("maxclients"):
            return str(tunnel.get("maxclients"))
        try:
            _max_clients = ipaddress.IPv4Network(tunnel.get("tunnel_network"),strict=False).num_addresses - 2
        except (ValueError,TypeError):
            return "" ## no IPv4 tunnel network (IPv6 only)
        if not tunnel.get("subnet"):
            _max_clients = int(_max_clients / 4) ## net30: 4 addresses per client
        return str(max(1,_max_clients))

    @staticmethod
    def _openvpn_client_list(status):
        ## CLIENT_LIST lines of "status 2", columns by the HEADER line
        _header = []
        _ret = []
        for _line in status.splitlines():
            _fields = [_field.strip() for _field in _line.split(",")]
            if _fields[:2] == ["HEADER","CLIENT_LIST"]:
                _header = _fields[2:]
            elif _fields[0] == "CLIENT_LIST" and _header:
                _ret.append(dict(zip(_header,_fields[1:])))
        return _ret

    def checklocal_openvpn(self):
        _ret = []
        _cfr = self._config_reader().get("openvpn")
        _cfn = (self._config_reader().get("OPNsense") or {}).get("OpenVPN")
        if type(_cfr) != dict:
            _cfr = {}
        if type(_cfn) != dict:
            _cfn = {}

        if "openvpn-csc" in _cfr.keys():
            _cso = _cfr.get("openvpn-csc") ## pre v23.7
        else:
            _cso = _cfn.get("Overwrites")
            if type(_cso) == dict:
                _cso = _cso.get("Overwrite")
        _monitored_clients = {}
        if type(_cso) == dict:
            _cso = [_cso]
        if type(_cso) == list:
            for _overwrite in _cso:
                if type(_overwrite) != dict or not _overwrite.get("common_name"):
                    continue
                if _overwrite.get("disable") == "1" or _overwrite.get("enabled") == "0":
                    continue
                _monitored_clients[_overwrite.get("common_name").upper()] = dict(_overwrite,current=[])

        _now = time.time()
        _tunnels = self._openvpn_tunnels()
        for _server in _tunnels:
            _server_cert = self._get_certificate(_server.get("certref"))
            _server["status"] = 0
            _server["expiredays"] = 0
            _server["expiredate"] = "no certificate found"
            if _server_cert:
                _notvalidafter = _server_cert.get("not_valid_after",0)
                _server["expiredays"] = int((_notvalidafter - _now) / 86400)
                _server["expiredate"] = time.strftime("Cert Expire: %d.%m.%Y",time.localtime(_notvalidafter))
                if _server["expiredays"] < 61:
                    _server["status"] = 2 if _server["expiredays"] < 31 else 1
                else:
                    _server["expiredate"] = "\\n" + _server["expiredate"]

            if _server["p2p"]: ## client instances, legacy clients and p2p servers: one connection
                try:
                    _server["bytesin"], _server["bytesout"] = self._get_traffic("openvpn",
                        "SRV_{name}".format(**_server),
                        *(map(lambda x: int(x),re.findall(r"bytes\w+=(\d+)",self._read_from_openvpnsocket(_server["socket"],"load-stats"))))
                    )
                    _states = [_line for _line in self._read_from_openvpnsocket(_server["socket"],"state 1").strip().splitlines() if _line.strip() and _line.strip() != "END"]
                    _state = (_states[-1].strip().split(",") + [""] * 9)[:9]
                except Exception: ## socket missing or not answering: openvpn not running
                    _ret.append('2 "OpenVPN Connection: {name}" connections_ssl_vpn=0;;|expiredays={expiredays}|if_in_octets=0|if_out_octets=0 Server down Port:{local_port}/{protocol} {expiredate}'.format(**_server))
                    continue
                _server["connstate"] = _state[1]
                if _server["connstate"] == "CONNECTED":
                    _server["vpn_ipaddr"] = _state[3]
                    _server["remote_ipaddr"] = _state[4] or _state[6] ## client: remote server, p2p server: remote peer
                    _server["remote_port"] = _state[5] or _state[7]
                    _ret.append('{status} "OpenVPN Connection: {name}" connections_ssl_vpn=1;;|if_in_octets={bytesin}|if_out_octets={bytesout}|expiredays={expiredays} Connected {remote_ipaddr}:{remote_port} {vpn_ipaddr} {expiredate}'.format(**_server))
                elif _server["type"] == "client":
                    _server["status"] = 2
                    _ret.append('{status} "OpenVPN Connection: {name}" connections_ssl_vpn=0;;|if_in_octets={bytesin}|if_out_octets={bytesout}|expiredays={expiredays} {connstate} {expiredate}'.format(**_server))
                else:
                    _server["status"] = max(_server["status"],1)
                    _ret.append('{status} "OpenVPN Connection: {name}" connections_ssl_vpn=0;;|if_in_octets={bytesin}|if_out_octets={bytesout}|expiredays={expiredays} waiting on Port {local_port}/{protocol} {expiredate}'.format(**_server))
                continue

            _server["maxclients"] = self._openvpn_maxclients(_server)
            try:
                _server["bytesin"], _server["bytesout"] = self._get_traffic("openvpn",
                    "SRV_{name}".format(**_server),
                    *(map(lambda x: int(x),re.findall(r"bytes\w+=(\d+)",self._read_from_openvpnsocket(_server["socket"],"load-stats"))))
                )
                _clients = self._openvpn_client_list(self._read_from_openvpnsocket(_server["socket"],"status 2"))
            except Exception: ## socket missing or not answering: openvpn not running
                _ret.append('2 "OpenVPN Server: {name}" connections_ssl_vpn=0;;{maxclients}|expiredays={expiredays}|if_in_octets=0|if_out_octets=0 Server down Port:{local_port}/{protocol} {expiredate}'.format(**_server))
                continue

            _now = int(time.time())
            for _client_raw in _clients:
                try:
                    _username = _client_raw.get("Username","UNDEF")
                    _client = {
                        "server"         : _server.get("name"),
                        "common_name"    : _client_raw.get("Common Name",""),
                        ## "udp4:198.51.100.7:51234" (openvpn 2.6+), "198.51.100.7:51234", "[2001:db8::7]:51234"
                        "remote_ip"      : re.sub(r"^(?:udp|tcp)[46]?(?:-server|-client)?:","",_client_raw.get("Real Address","")).rsplit(":",1)[0].strip("[]"),
                        "vpn_ip"         : _client_raw.get("Virtual Address",""),
                        "vpn_ipv6"       : _client_raw.get("Virtual IPv6 Address",""),
                        "bytes_received" : int(_client_raw.get("Bytes Received") or 0),
                        "bytes_sent"     : int(_client_raw.get("Bytes Sent") or 0),
                        "uptime"         : _now - int(_client_raw.get("Connected Since (time_t)") or _now),
                        "username"       : _username if _username != "UNDEF" else _client_raw.get("Common Name",""),
                        "cipher"         : _client_raw.get("Data Channel Cipher",""),
                    }
                except ValueError:
                    continue
                if _client["username"].upper() in _monitored_clients:
                    _monitored_clients[_client["username"].upper()]["current"].append(_client)

            _server["clientcount"] = len(_clients)
            _ret.append('{status} "OpenVPN Server: {name}" connections_ssl_vpn={clientcount};;{maxclients}|if_in_octets={bytesin}|if_out_octets={bytesout}|expiredays={expiredays} {clientcount}/{maxclients} Connections Port:{local_port}/{protocol} {expiredate}'.format(**_server))

        _inactive_vips = self._carp_inactive_vips()
        if _inactive_vips:
            _references = {_tunnel["name"]: _tunnel["carp"] for _tunnel in _tunnels}
            for _index, _line in enumerate(_ret):
                _name = re.search(r'"OpenVPN (?:Server|Connection): (.*?)"',_line)
                if _name:
                    _ret[_index] = self._carp_inactive_line(_line,_inactive_vips,*_references.get(_name.group(1),[]))

        for _client in _monitored_clients.values():
            _current_conn = _client.get("current",[])
            if _client.get("disable") == 1:
                continue
            if not _client.get("description"):
                _client["description"] = _client.get("common_name")
            _client["description"] = _client["description"].strip(" \r\n")
            _client["expiredays"] = 0
            _client["expiredate"] = "no certificate found"
            _client["status"] = 3
            _cert = self._get_certificate_by_cn(_client.get("common_name"))
            if _cert:
                _notvalidafter = _cert.get("not_valid_after")
                _client["expiredays"] = int((_notvalidafter - _now) / 86400)
                _client["expiredate"] = time.strftime("Cert Expire: %d.%m.%Y",time.localtime(_notvalidafter))
                if _client["expiredays"] < 61:
                    _client["status"] = 2 if _client["expiredays"] < 31 else 1
                else:
                    _client["expiredate"] = "\\n" + _client["expiredate"]

            if _current_conn:
                _client["uptime"] = max(map(lambda x: x.get("uptime"),_current_conn))
                _client["count"] = len(_current_conn)
                _client["bytes_received"], _client["bytes_sent"] = self._get_traffic("openvpn",
                    "CL_{description}".format(**_client),
                    sum(map(lambda x: x.get("bytes_received"),_current_conn)),
                    sum(map(lambda x: x.get("bytes_sent"),_current_conn))
                )
                _client["status"] = 0 if _client["status"] == 3 else _client["status"]
                _client["longdescr"] = ""
                for _conn in _current_conn:
                    _client["longdescr"] += "Server:{server} {remote_ip}:{vpn_ip} {cipher} ".format(**_conn)
                _ret.append('{status} "OpenVPN Client: {description}" connectiontime={uptime}|connections_ssl_vpn={count}|if_in_octets={bytes_received}|if_out_octets={bytes_sent}|expiredays={expiredays} {longdescr} {expiredate}'.format(**_client))
            else:
                _ret.append('{status} "OpenVPN Client: {description}" connectiontime=0|connections_ssl_vpn=0|if_in_octets=0|if_out_octets=0|expiredays={expiredays} Nicht verbunden {expiredate}'.format(**_client))
        return _ret

    @staticmethod
    def _as_list(value):
        if type(value) == list:
            return [_entry for _entry in value if type(_entry) == dict]
        return [value] if type(value) == dict else []

    @staticmethod
    def _ipsec_tunnel(name,condata,children=None):
        ## local check of one IKE connection from list_status.py (vici list-conns/list-sas)
        ## children: {child name: description} of a swanctl connection, all must be up; None (legacy): at least one
        _con = {
            "status"            : 2,
            "bytes-received"    : 0,
            "bytes-sent"        : 0,
            "life-time"         : 0,
            "state"             : "unknown",
            "remote-host"       : "unknown",
            "remote-name"       : name,
            "local-id"          : condata.get("local-id"),
            "remote-id"         : condata.get("remote-id")
        }
        _children_up = set()
        for _sas in condata.get("sas",[]):
            _con["state"] = _sas.get("state")
            _con["local-id"] = _sas.get("local-id")
            _con["remote-id"] = _sas.get("remote-id")
            if _sas.get("state") != "ESTABLISHED":
                continue
            _con["remote-host"] = _sas.get("remote-host")
            for _child in (_sas.get("child-sas") or {}).values():
                if _child.get("state") != "INSTALLED":
                    continue
                _children_up.add(_child.get("name"))
                _install_time = max(1,int(_child.get("install-time","1")))
                _con["bytes-received"] += int(int(_child.get("bytes-in","0")) /_install_time)
                _con["bytes-sent"] += int(int(_child.get("bytes-out","0")) /_install_time)
                _con["life-time"] = max(_con["life-time"],_install_time)
        _missing = [_description for _name, _description in (children or {}).items() if _name not in _children_up]
        if _children_up and not _missing:
            _con["status"] = 0
            return "{status} \"IPsec Tunnel: {remote-name}\" if_in_octets={bytes-received}|if_out_octets={bytes-sent}|lifetime={life-time} {state} {local-id} - {remote-id}({remote-host})".format(**_con)
        if _children_up:
            _con["status"] = 1
            _con["phase2"] = "{0}/{1} children up, down: {2}".format(len(children) - len(_missing),len(children),", ".join(_missing))
            return "{status} \"IPsec Tunnel: {remote-name}\" if_in_octets={bytes-received}|if_out_octets={bytes-sent}|lifetime={life-time} {phase2} {state} {local-id} - {remote-id}({remote-host})".format(**_con)
        if condata.keys():
            return "{status} \"IPsec Tunnel: {remote-name}\" if_in_octets=0|if_out_octets=0|lifetime=0 not connected ({state}) {local-id} - {remote-id}({remote-host})".format(**_con)
        return "{status} \"IPsec Tunnel: {remote-name}\" if_in_octets=0|if_out_octets=0|lifetime=0 not running".format(**_con)

    def checklocal_ipsec(self):
        ## legacy tunnels (phase 1/2) and connections (swanctl, OPNsense 23.1+; PRs #37, #69, #72)
        _ret = []
        _config = self._config_reader()
        _ipsec_config = _config.get("ipsec") if type(_config.get("ipsec")) == dict else {}
        _general = ((_config.get("OPNsense") or {}).get("IPsec") or {}).get("general") or {}
        if _ipsec_config.get("enable") != "1" and _general.get("enabled") != "1":
            return []
        try:
            _json_data = json.loads(self._run_prog("/usr/local/opnsense/scripts/ipsec/list_status.py"))
        except ValueError: ## "ipsec not active" or nothing: strongswan is not running
            _json_data = {}
        if type(_json_data) != dict:
            _json_data = {}

        _inactive_vips = self._carp_inactive_vips()
        for _phase1 in self._as_list(_ipsec_config.get("phase1")):
            if "disabled" in _phase1:
                continue
            _name = (_phase1.get("descr") or "").strip() or _phase1.get("remote-gateway") or "con{0}".format(_phase1.get("ikeid"))
            _line = self._ipsec_tunnel(_name,_json_data.get("con{0}".format(_phase1.get("ikeid")),{}))
            _ret.append(self._carp_inactive_line(_line,_inactive_vips,_phase1.get("interface")))

        _swanctl = (_config.get("OPNsense") or {}).get("Swanctl") or {}
        _children = self._as_list((_swanctl.get("children") or {}).get("child"))
        for _connection in self._as_list((_swanctl.get("Connections") or {}).get("Connection")):
            if _connection.get("enabled") != "1":
                continue
            _uuid = _connection.get("@uuid","")
            _name = (_connection.get("description") or "").strip() or _connection.get("remote_addrs") or _uuid
            _required = dict((_child.get("@uuid"),(_child.get("description") or "").strip() or _child.get("@uuid"))
                             for _child in _children if _child.get("connection") == _uuid and _child.get("enabled") == "1")
            _line = self._ipsec_tunnel(_name,_json_data.get(_uuid,{}),_required)
            _ret.append(self._carp_inactive_line(_line,_inactive_vips,*(_connection.get("local_addrs") or "").replace(" ","").split(",")))
        return _ret

    def checklocal_wireguard(self):
        _ret = []
        try:
            _clients = self._config_reader().get("OPNsense").get("wireguard").get("client").get("clients").get("client")
            if type(_clients) != list:
                _clients = [_clients] if _clients else []
            _clients = dict(map(lambda x: (x.get("pubkey"),x),_clients))
        except:
            return []
        try:
            _servers = self._config_reader().get("OPNsense").get("wireguard").get("server").get("servers").get("server")
            if type(_servers) != list:
                _servers = [_servers] if _servers else []
        except:
            _servers = None

        _active_peers = {} ## peer uuid -> interface of an enabled instance
        for _server in _servers or []:
            if _server.get("enabled") != "1":
                continue
            for _uuid in (_server.get("peers") or "").split(","):
                _active_peers.setdefault(_uuid.strip(),"wg{}".format(_server.get("instance")))

        _now = time.time()
        for _pubkey, _client in list(_clients.items()): ## fill defaults
            if _client.get("enabled") == "0" or (_servers is not None and _client.get("@uuid") not in _active_peers):
                del _clients[_pubkey] ## peer disabled or not used by an enabled instance
                continue
            _client["interface"] = _active_peers.get(_client.get("@uuid"),"")
            _client["endpoint"]  = ""
            _client["last_handshake"]  = 0
            _client["bytes_received"]  = 0
            _client["bytes_sent"] = 0
            _client["loaded"] = False
            ## without endpoint address (roadwarrior) only the peer itself can connect, so being disconnected is no error
            _client["dialin"] = not _client.get("serveraddress")

        _dump = self._run_prog(["wg","show","all","dump"]).strip()
        for _line in _dump.split("\n"):
            _values = _line.split("\t")
            if len(_values) != 9:
                continue
            _client = _clients.get(_values[1].strip())
            if not _client:
                continue
            _client["interface"] = _values[0].strip()
            _client["endpoint"]  = _values[3].strip().rsplit(":",1)[0]
            _client["last_handshake"]  = int(_values[5].strip())
            _client["bytes_received"], _client["bytes_sent"]  = self._get_traffic("wireguard",_values[0].strip(),int(_values[6].strip()),int(_values[7].strip()))
            _client["loaded"] = True

        for _client in _clients.values():
            if not _client["loaded"]:
                _client["status"] = 2
                _client["state"] = "peer not loaded"
            ## wireguard drops a session 180s after the last handshake; tunnels keep 5min to avoid flapping
            elif _now - _client["last_handshake"] <= (180 if _client["dialin"] else 300):
                _client["status"] = 0
                _client["state"] = "online, IP:{0}".format(_client["endpoint"])
            else:
                _client["status"] = 0 if _client["dialin"] else 2
                if _client["last_handshake"] == 0:
                    _client["state"] = "offline, no handshake since start"
                else:
                    _age = int(_now - _client["last_handshake"])
                    _age = "{0}d {1}h".format(_age // 86400,_age % 86400 // 3600) if _age >= 86400 else "{0}h {1}m".format(_age // 3600,_age % 3600 // 60)
                    _client["state"] = "offline, last handshake {0} ago, last IP:{1}".format(_age,_client["endpoint"])
            _ret.append('{status} "WireGuard Client: {name}" if_in_octets={bytes_received}|if_out_octets={bytes_sent} {interface}: {state} - {tunneladdress}'.format(**_client))

        return _ret

    @staticmethod
    def _checkmk_quote(value):
        return str(value if value not in (None,"") else "unknown").replace('"',"'").strip()

    @staticmethod
    def _first_dict_value(data,*keys,default=""):
        if type(data) != dict:
            return default
        for _key in keys:
            if _key in data and data.get(_key) not in (None,""):
                return data.get(_key)
        return default

    @staticmethod
    def _parse_netbird_bytes(value):
        if type(value) in (int,float):
            return int(value)
        if type(value) != str:
            return 0
        _match = re.search(r"([\d.]+)\s*([KMGTPE]?i?B)?",value.strip(),re.I)
        if not _match:
            return 0
        _number = float(_match.group(1))
        _unit = (_match.group(2) or "B").lower()
        _factor = {
            "b": 1,
            "kb": 1000,
            "mb": 1000 ** 2,
            "gb": 1000 ** 3,
            "tb": 1000 ** 4,
            "kib": 1024,
            "mib": 1024 ** 2,
            "gib": 1024 ** 3,
            "tib": 1024 ** 4,
        }.get(_unit,1)
        return int(_number * _factor)

    @staticmethod
    def _parse_netbird_latency(value):
        if type(value) in (int,float):
            if value > 10000:
                return float(value) / 1_000_000.0
            return float(value)
        if type(value) != str:
            return 0
        _match = re.search(r"([\d.]+)\s*(ms|s)?",value.strip(),re.I)
        if not _match:
            return 0
        _latency = float(_match.group(1))
        if (_match.group(2) or "").lower() == "s":
            _latency *= 1000
        return _latency

    @staticmethod
    def _parse_netbird_timestamp(value):
        if type(value) in (int,float):
            return int(value)
        if type(value) != str or not value.strip() or value.startswith("0001-01-01"):
            return 0
        try:
            return int(datetime.fromisoformat(value.replace("Z","+00:00")).timestamp())
        except:
            return 0

    @staticmethod
    def _netbird_state_label(value):
        if type(value) == dict:
            if value.get("connected") == True:
                return "Connected"
            if value.get("error"):
                return "Error"
            if value.get("connected") == False:
                return "Disconnected"
            return "unknown"
        if type(value) == bool:
            return "Connected" if value else "Disconnected"
        return str(value if value not in (None,"") else "unknown")

    @staticmethod
    def _first_existing_executable(*candidates):
        for _candidate in candidates:
            if os.path.isabs(_candidate) and os.path.exists(_candidate) and os.access(_candidate,os.X_OK):
                return _candidate
        return candidates[-1]

    def _netbird_wg_dump(self):
        _ret = {}
        _wg_bin = self._first_existing_executable("/usr/local/bin/wg","/usr/bin/wg","wg")
        try:
            _dump = self._run_prog([_wg_bin,"show","all","dump"],timeout=10).strip()
        except FileNotFoundError:
            return _ret
        for _line in _dump.split("\n"):
            _values = _line.split("\t")
            if len(_values) != 9:
                continue
            _ret[_values[1].strip()] = {
                "interface": _values[0].strip(),
                "endpoint": _values[3].strip(),
                "last_handshake": int(_values[5].strip() or 0),
                "bytes_received_total": int(_values[6].strip() or 0),
                "bytes_sent_total": int(_values[7].strip() or 0),
            }
        return _ret

    def _netbird_peer_list(self,netbird_status):
        _peers = netbird_status.get("peers",[])
        if type(_peers) == dict:
            _peers = _peers.get("details",_peers.get("peers",list(_peers.values())))
        if type(_peers) == dict:
            _peers = list(_peers.values())
        if type(_peers) != list:
            return []
        return list(filter(lambda x: type(x) == dict,_peers))

    def _netbird_enabled(self):
        ## plugin os-netbird (Settings > enable, written to /etc/rc.conf.d/netbird) or netbird_enable in rc.conf
        try:
            if (((self._config_reader().get("OPNsense") or {}).get("netbird") or {}).get("settings") or {}).get("general",{}).get("enable") == "1":
                return True
        except AttributeError:
            pass
        for _rcfile in ("/etc/rc.conf.d/netbird","/etc/rc.conf","/etc/rc.conf.local"):
            try:
                with open(_rcfile,"r") as _f:
                    _enable = re.findall(r"^\s*netbird_enable\s*=\s*\"?(\w+)",_f.read(),re.M)
            except OSError:
                continue
            if _enable:
                return _enable[-1].upper() in ("YES","TRUE","ON","1")
        return False

    def checklocal_netbird(self):
        if not self._netbird_enabled():
            return [] ## not installed or switched off; "netbird status" would wait 20s for a daemon that does not run
        _netbird_bin = self._first_existing_executable("/usr/local/bin/netbird","/usr/bin/netbird","netbird")
        try:
            _status_raw = self._run_prog([_netbird_bin,"status","--json"],timeout=20,ignore_error=True).strip()
        except FileNotFoundError:
            return []
        if not _status_raw:
            if os.path.isabs(_netbird_bin):
                return ['2 "NetBird" netbird_peers_connected=0|netbird_peers_total=0 netbird status returned no data']
            return []
        try:
            _status = json.loads(_status_raw)
        except:
            return ['2 "NetBird" netbird_peers_connected=0|netbird_peers_total=0 Unable to parse netbird status JSON']

        _peers = self._netbird_peer_list(_status)
        _wg_peers = self._netbird_wg_dump()
        _daemon_state = self._netbird_state_label(self._first_dict_value(_status,"status","daemonStatus","daemon_state",default="unknown"))
        _management_state = self._netbird_state_label(self._first_dict_value(_status,"managementState","management","managementStatus",default="unknown"))
        _signal_state = self._netbird_state_label(self._first_dict_value(_status,"signalState","signal","signalStatus",default="unknown"))
        _peer_summary = _status.get("peers",{}) if type(_status.get("peers")) == dict else {}
        _connected_count = int(_peer_summary.get("connected",len(list(filter(lambda x: str(self._first_dict_value(x,"connectionStatus","status",default="")).lower() == "connected",_peers)))))
        _total_count = int(_peer_summary.get("total",len(_peers)))
        _relayed_count = len(list(filter(lambda x: str(self._first_dict_value(x,"connType","connectionType",default="")).lower() == "relayed",_peers)))
        _summary_status = 0
        if str(_daemon_state).lower() != "connected":
            _summary_status = 2
        elif str(_management_state).lower().startswith(("disconnected","error","failed")) or str(_signal_state).lower().startswith(("disconnected","error","failed")):
            _summary_status = 1
        _ret = [
            '{0} "NetBird" netbird_peers_connected={1}|netbird_peers_total={2}|netbird_peers_relayed={3} Daemon:{4} Management:{5} Signal:{6}'.format(
                _summary_status,
                _connected_count,
                _total_count,
                _relayed_count,
                self._checkmk_quote(_daemon_state),
                self._checkmk_quote(_management_state),
                self._checkmk_quote(_signal_state)
            )
        ]

        for _peer in _peers:
            _pubkey = self._first_dict_value(_peer,"pubKey","publicKey","pub_key","public_key")
            _wg_peer = _wg_peers.get(_pubkey,{})
            _name = self._first_dict_value(_peer,"fqdn","hostname","name","dnsLabel","netbirdIp","ip",default=_pubkey[:12] if _pubkey else "unknown")
            _ipaddr = self._first_dict_value(_peer,"netbirdIp","netbirdIP","ip","IP",default="-")
            _connection_status = self._first_dict_value(_peer,"connectionStatus","status",default="unknown")
            _connection_type = self._first_dict_value(_peer,"connType","connectionType",default="-")
            _latency = self._parse_netbird_latency(self._first_dict_value(_peer,"latency","latencyMs",default=0))
            _last_handshake = self._parse_netbird_timestamp(self._first_dict_value(_peer,"lastHandshake","lastWireguardHandshake","lastWireGuardHandshake",default=0))
            if not _last_handshake:
                _last_handshake = _wg_peer.get("last_handshake",0)
            _handshake_age = 0 if not _last_handshake else int(time.time() - _last_handshake)

            _bytes_received_total = self._parse_netbird_bytes(self._first_dict_value(_peer,"transferReceived","bytesReceived","bytesRx","rxBytes","receivedBytes",default=0))
            _bytes_sent_total = self._parse_netbird_bytes(self._first_dict_value(_peer,"transferSent","bytesSent","bytesTx","txBytes","sentBytes",default=0))
            if not _bytes_received_total and not _bytes_sent_total:
                _transfer = self._first_dict_value(_peer,"transferStatus","transfer","transferStatusReceivedSent",default="")
                if type(_transfer) == str and "/" in _transfer:
                    _bytes_received_total, _bytes_sent_total = map(self._parse_netbird_bytes,_transfer.split("/",1))
            if not _bytes_received_total and not _bytes_sent_total and _wg_peer:
                _bytes_received_total = _wg_peer.get("bytes_received_total",0)
                _bytes_sent_total = _wg_peer.get("bytes_sent_total",0)
            _bytes_received, _bytes_sent = self._get_traffic("netbird",_pubkey or _name,_bytes_received_total,_bytes_sent_total)

            _status_text = str(_connection_status).lower()
            if _status_text == "connected":
                _service_status = 0
                if _last_handshake and _handshake_age > 300:
                    _service_status = 1
            elif _status_text == "idle":
                ## offline peer or lazy connection not needed right now: OK unless netbird_idle says otherwise
                _service_status = {"ok": 0,"warn": 1,"crit": 2}.get(self.netbird_idle,0)
            elif _status_text == "connecting":
                _service_status = 1
            else:
                _service_status = 2

            _details = "{0} {1} {2}".format(_connection_status,_connection_type,_ipaddr)
            if _wg_peer.get("interface"):
                _details += " {0}".format(_wg_peer.get("interface"))
            if _last_handshake:
                _details += " handshake_age={0}s".format(_handshake_age)
            _ret.append('{0} "NetBird Peer: {1}" netbird_connected={2}|latency={3}|connectiontime={4}|if_in_octets={5}|if_out_octets={6} {7}'.format(
                _service_status,
                self._checkmk_quote(_name),
                1 if _status_text == "connected" else 0,
                _latency,
                _handshake_age,
                _bytes_received,
                _bytes_sent,
                self._checkmk_quote(_details)
            ))

        return _ret

    def checklocal_unbound(self):
        _ret = []
        try:
            _output = self._run_prog(["/usr/local/sbin/unbound-control", "-c", "/var/unbound/unbound.conf", "stats_noreset"])
            _unbound_stat = dict(
                map(
                    lambda x: (x[0].replace(".","_"),float(x[1])),
                        re.findall(r"total\.([\w.]+)=([\d.]+)",_output)
                )
            )
            _ret.append("0 \"Unbound DNS\" dns_successes={num_queries:.0f}|dns_recursion={num_recursivereplies:.0f}|dns_cachehits={num_cachehits:.0f}|dns_cachemiss={num_cachemiss:.0f}|avg_response_time={recursion_time_avg} Unbound running".format(**_unbound_stat))
        except:
            _ret.append("2 \"Unbound DNS\" dns_successes=0|dns_recursion=0|dns_cachehits=0|dns_cachemiss=0|avg_response_time=0 Unbound not running")
        return _ret

    CERT_WARN_DAYS = 30
    CERT_CRIT_DAYS = 14
    CERT_GONE_DAYS = 30 ## expired longer: no longer in use, no service

    def checklocal_certificates(self):
        ## certificates and CAs of System > Trust (#66); ACME certificates have their own service "ACME Cert";
        ## only own CAs (with private key): CAs imported without key are intermediates of the ACME client or trust anchors
        _ret = []
        _config = self._config_reader()
        _acme = ((_config.get("OPNsense") or {}).get("AcmeClient") or {}).get("certificates") or {}
        _acme_refids = set(_cert.get("certRefId") for _cert in self._as_list(_acme.get("certificate")))
        _now = time.time()
        _names = set()
        for _kind, _prefix in (("ca","CA"),("cert","Certificate")):
            for _entry in self._as_list(_config.get(_kind)):
                if not _entry.get("crt") or _entry.get("refid") in _acme_refids:
                    continue ## signing request without certificate, or ACME
                if (_entry.get("descr") or "").strip().endswith("(ACME Client)"):
                    continue ## imported by the ACME client, also older ones no longer referenced
                if _kind == "ca" and not _entry.get("prv"):
                    continue
                try:
                    _x509 = x509.load_pem_x509_certificate(base64.b64decode(_entry.get("crt")),crypto_default_backend())
                except Exception:
                    continue
                _cn = self.get_common_name(_x509.subject)
                _description = (_entry.get("descr") or "").strip() or _cn or _entry.get("refid")
                if {_description.lower(),_cn.lower(),str(_entry.get("refid")).lower()} & set(self.skipcert):
                    continue
                _notvalidafter = _x509.not_valid_after_utc.timestamp()
                if _now - _notvalidafter > self.CERT_GONE_DAYS * 86400:
                    continue
                _name = "{0}: {1}".format(_prefix,re.sub(r"['\"]","",_description)) ## quotes break the local check format
                if _name in _names: ## two entries with the same description
                    _name = f"{_name} ({_entry.get('refid')})"
                _names.add(_name)
                _days = int((_notvalidafter - _now) // 86400)
                _expire = time.strftime("%d.%m.%Y",time.localtime(_notvalidafter))
                _when = f"expired on {_expire}" if _days < 0 else f"expires on {_expire} ({_days} days)"
                _text = re.sub(r"['\"]","",f"CN {_cn}, issuer {self.get_common_name(_x509.issuer)}, {_when}")
                _ret.append(f'P "{_name}" expiredays={_days};{self.CERT_WARN_DAYS}:;{self.CERT_CRIT_DAYS}: {_text}')
        return _ret

    CADDY_CERTDIR = "/var/db/caddy/data/caddy/certificates"

    @staticmethod
    def _tcp_reachable(host,port,timeout=2):
        try:
            socket.create_connection((host,int(port)),timeout=timeout).close()
            return True
        except (OSError,ValueError):
            return False

    def _caddy_certificate(self,domain):
        ## newest certificate Caddy manages for the domain (any issuer: acme, zerossl, local); None if there is none
        _name = domain.replace("*","wildcard_")
        _best = None
        for _file in glob.glob(os.path.join(self.CADDY_CERTDIR,"*",_name,f"{_name}.crt")):
            try:
                with open(_file,"r") as _f:
                    _x509 = x509.load_pem_x509_certificate(_f.read().encode(),crypto_default_backend())
            except (OSError,ValueError):
                continue
            if not _best or _x509.not_valid_after_utc > _best.not_valid_after_utc:
                _best = _x509
        return _best

    def checklocal_caddy(self):
        ## one service per domain of the reverse proxy (plugin os-caddy): upstreams reachable, certificate renewed
        _caddy = ((self._config_reader().get("OPNsense") or {}).get("caddy")) or {}
        if (_caddy.get("general") or {}).get("enabled") != "1":
            return []
        _proxy = _caddy.get("reverseproxy") or {}
        _handles = [_h for _h in self._as_list(_proxy.get("handle")) if _h.get("enabled") == "1"]
        _subdomains = dict((_s.get("@uuid"),_s.get("reverse")) for _s in self._as_list(_proxy.get("subdomain")))
        _ret = []
        _now = time.time()
        for _domain in self._as_list(_proxy.get("reverse")):
            if _domain.get("enabled") != "1" or not _domain.get("FromDomain"):
                continue
            _uuid = _domain.get("@uuid")
            _name = _domain.get("FromDomain").strip()
            _status = 0
            _texts = []
            ## upstreams of the handles of the domain and its subdomains
            _upstreams = []
            for _handle in _handles:
                if _handle.get("reverse") != _uuid and _subdomains.get(_handle.get("subdomain")) != _uuid:
                    continue
                if _handle.get("HandleDirective","reverse_proxy") != "reverse_proxy":
                    continue
                _port = _handle.get("ToPort") or ("443" if _handle.get("HttpTls") == "1" else "80")
                for _host in (_handle.get("ToDomain") or "").replace(" ",",").split(","):
                    if _host:
                        _upstreams.append(f"{_host}:{_port}" if ":" not in _host else f"[{_host}]:{_port}")
            _down = [_up for _up in _upstreams if not self._tcp_reachable(_up.rsplit(":",1)[0].strip("[]"),_up.rsplit(":",1)[1])]
            if _upstreams:
                if len(_down) == len(_upstreams):
                    _status = 2
                elif _down:
                    _status = 1
                _texts.append("upstreams {0}/{1} reachable{2}".format(len(_upstreams) - len(_down),len(_upstreams),
                              ", down: " + ", ".join(_down) if _down else ""))
            ## certificate: Caddy renews when a third of the lifetime is left (Let's Encrypt 90 days, internal CA 12 hours)
            _expiredays = ""
            if _domain.get("CustomCertificate"):
                _texts.append("custom certificate (service Certificate)")
            elif _domain.get("DisableTls") == "1" or _name.startswith(("http://",":")):
                pass
            else:
                _cert = self._caddy_certificate(_name)
                if not _cert:
                    _status = max(_status,1)
                    _texts.append("no certificate yet")
                else:
                    _start, _end = _cert.not_valid_before_utc.timestamp(), _cert.not_valid_after_utc.timestamp()
                    _left = _end - _now
                    _lifetime = max(_end - _start,1)
                    _expiredays = "|expiredays={0:.1f}".format(_left / 86400)
                    _when = time.strftime("%d.%m.%Y %H:%M",time.localtime(_end))
                    if _left < _lifetime / 12:
                        _status = 2
                        _texts.append(f"certificate {'expired' if _left < 0 else 'expires'} {_when}, renewal failed")
                    elif _left < _lifetime / 6:
                        _status = max(_status,1)
                        _texts.append(f"certificate expires {_when}, renewal overdue")
                    else:
                        _texts.append(f"certificate valid until {_when} ({self.get_common_name(_cert.issuer)})")
            _ret.append('{0} "Caddy Domain: {1}" upstreams_up={2}|upstreams={3}{4} {5}'.format(
                _status,_name,len(_upstreams) - len(_down),len(_upstreams),_expiredays,", ".join(_texts) or "OK"))
        return _ret

    ## Disks: SMART state and wearout of physical disks, like "PVE Disks" of cmk-push-agent. Only what Checkmk's
    ## smart_posix does not evaluate: self-assessment, attributes below the vendor threshold, last self-test, rise of
    ## counters Checkmk ignores (198, SAS grown defects/uncorrected errors), NVMe spare close to the threshold, and the
    ## remaining life of SSD/NVMe with a forecast. Needs smartctl (plugin os-smart).
    DISKS_CACHE = 1800 ## seconds; smartctl reads every disk
    DISKS_STATE = os.path.join(VARDIR,"disks.json")
    WEAR_WARN = 20 ## remaining life in %
    WEAR_CRIT = 10
    FORECAST_WARN_DAYS = 180
    FORECAST_CRIT_DAYS = 60
    FORECAST_MIN_DROP = 2 ## percentage points over at least FORECAST_MIN_DAYS before a forecast is made
    FORECAST_MIN_DAYS = 30
    FORECAST_WINDOW_DAYS = 365
    SMART_RECENT_DAYS = 7 ## a rising counter warns for a week
    NVME_SPARE_MARGIN = 10
    VIRTUAL_MODEL_RE = r"QEMU|VBOX|VMware|Virtual|Msft"
    ## SMART attribute names (smartmontools drivedb) whose normalized value is the remaining life, in the order of
    ## Proxmox (PVE::Diskmanage::get_wear_leveling_info) so that the value matches the Wearout column of Proxmox
    WEAR_ATTRIBUTE_NAMES = ("Media_Wearout_Indicator","SSD_Life_Left","Wear_Leveling_Count","Perc_Write/Erase_Ct_BC",
                            "Perc_Rated_Life_Remain","Remaining_Lifetime_Perc","Percent_Lifetime_Remain","Lifetime_Left",
                            "PCT_Life_Remaining","Lifetime_Remaining","Percent_Life_Remaining","Percent_Lifetime_Used",
                            "Perc_Rated_Life_Used")
    WEAR_ATTRIBUTES = (177,231,233,202,169,173) ## last fallback by id, for drives without name in the drivedb

    def _smartctl_json(self,*args):
        try:
            _out = subprocess.run(["smartctl","-j"] + list(args),capture_output=True,text=True,timeout=30,stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return {"_error": "timeout after 30s"}
        except OSError as e:
            return {"_error": str(e)}
        try:
            _json = json.loads(_out.stdout)
        except ValueError:
            return {"_error": (_out.stdout or _out.stderr).strip()[:200] or f"exit {_out.returncode}"}
        _json["_rc"] = _out.returncode
        return _json

    def _disks_state(self,state=None):
        ## counters and wearout history across restarts of the agent
        try:
            if state is None:
                with open(self.DISKS_STATE,"r") as _f:
                    return json.load(_f)
            os.makedirs(os.path.dirname(self.DISKS_STATE),exist_ok=True)
            with open(self.DISKS_STATE + ".tmp","w") as _f:
                json.dump(state,_f)
            os.replace(self.DISKS_STATE + ".tmp",self.DISKS_STATE)
        except (OSError,ValueError):
            pass
        return {}

    @staticmethod
    def _disk_zfs_hint(device,zpool_status):
        ## replacement hint: the pool of the disk, if it is in one
        _names = [os.path.basename(device)]
        _nvme = re.match(r"nvme(\d+)$",_names[0])
        if _nvme: ## smartctl talks to /dev/nvme0, ZFS uses the namespace nda0 (or nvd0)
            _names += [f"nda{_nvme.group(1)}",f"nvd{_nvme.group(1)}"]
        _pool = None
        for _line in zpool_status.splitlines():
            _m = re.match(r"\s*pool:\s*(\S+)",_line)
            if _m:
                _pool = _m.group(1)
            elif _pool and any(re.search(rf"(^|/){re.escape(_n)}(p\d+|s\d+)?\s",_line.strip() + " ") for _n in _names):
                return f"ZFS pool {_pool}: replace the disk with zpool replace {_pool} (then boot loader: gpart bootcode)"
        return f"save/move the data of {device}"

    def _disk_records(self):
        ## physical disks from smartctl --scan-open: [(device, smartctl -a json)], virtual ones counted only
        _scan = self._smartctl_json("--scan-open")
        if "_error" in _scan:
            return None, 0, _scan["_error"]
        _records = []
        _serials = set()
        _virtual = 0
        for _dev in _scan.get("devices",[]):
            if _dev.get("open_error"):
                continue ## e.g. /dev/nda0 next to /dev/nvme0 of the same NVMe disk
            _name = _dev.get("name")
            ## -l devstat: ATA device statistics with the standard "Percentage Used Endurance Indicator"
            _data = self._smartctl_json("-a","-l","devstat","-n","standby","-d",_dev.get("type","auto"),_name) if _dev.get("type") else self._smartctl_json("-a","-l","devstat","-n","standby",_name)
            if re.search(self.VIRTUAL_MODEL_RE,str(_data.get("model_name",""))):
                _virtual += 1
                continue
            _serial = _data.get("serial_number")
            if _serial and _serial in _serials:
                continue
            _serials.add(_serial)
            _records.append((_name,_data))
        return _records, _virtual, None

    def checklocal_disks(self):
        if not shutil.which("smartctl",path="/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin"):
            return [] ## plugin os-smart not installed
        _now = time.time()
        _cache = self._get_storedata("disks","lines")
        if _cache and _now - _cache.get("time",0) < self.DISKS_CACHE:
            return _cache.get("lines",[])
        _lines = self._disks_lines(_now)
        self._set_storedata("disks","lines",{"time": _now,"lines": _lines})
        return _lines

    def _disks_lines(self,now):
        _records, _virtual, _error = self._disk_records()
        if _error:
            return [f'3 "Disks" - smartctl --scan-open failed: {_error}']
        if not _records:
            if _virtual or self._run_prog("dmesg",timeout=10).lower().find("hypervisor:") > -1:
                return [] ## virtual machine: no physical disks
            return ['3 "Disks" disks=0;;;0 no disks found by smartctl --scan-open - check the controller (dmesg), smartctl --scan']
        _zpool = self._run_prog("zpool status -P",timeout=20)
        _state = self._disks_state()
        _ret = []
        _ssd = 0
        for _device, _data in _records:
            _lines, _is_ssd = self._disk_lines(_device,_data,_zpool,_state,now)
            _ret += _lines
            _ssd += _is_ssd
        self._disks_state(_state)
        _text = f"{len(_records)} disk(s) ({_ssd} SSD/NVMe, {len(_records) - _ssd} HDD/other)"
        if _virtual:
            _text += f", {_virtual} virtual without SMART hidden"
        return [f'0 "Disks" disks={len(_records)};;;0 {_text}'] + _ret

    def _disk_wear(self,data,attrs,nvme):
        ## remaining life in % and its source: NVMe, SMART attribute by name (like Proxmox), ATA device statistics,
        ## SAS endurance indicator, SMART attribute by id
        if type(nvme.get("percentage_used")) == int:
            return max(0,100 - nvme["percentage_used"]), "NVMe Percentage Used"
        for _name in self.WEAR_ATTRIBUTE_NAMES:
            for _attr in attrs.values():
                if _attr.get("name") == _name and type(_attr.get("value")) == int:
                    if _name.endswith("_Used"): ## raw value is the used life in percent
                        _raw = (_attr.get("raw") or {}).get("value")
                        if type(_raw) == int and 0 <= _raw <= 255:
                            return max(0,100 - _raw), _name
                        continue
                    return min(100,_attr["value"]), _name
        for _page in ((data.get("ata_device_statistics") or {}).get("pages") or []):
            for _entry in _page.get("table") or []:
                if _entry.get("name") == "Percentage Used Endurance Indicator" and type(_entry.get("value")) == int \
                        and (_entry.get("flags") or {}).get("valid",True):
                    return max(0,100 - _entry["value"]), "ATA Percentage Used Endurance Indicator"
        if type(data.get("scsi_percentage_used_endurance_indicator")) == int:
            return max(0,100 - data["scsi_percentage_used_endurance_indicator"]), "SAS Percentage Used Endurance Indicator"
        for _attr_id in self.WEAR_ATTRIBUTES:
            if _attr_id in attrs and type(attrs[_attr_id].get("value")) == int:
                return min(100,attrs[_attr_id]["value"]), "{0} ({1})".format(attrs[_attr_id].get("name",""),_attr_id)
        return None, ""

    def _disk_lines(self,device,data,zpool_status,state,now):
        _proto = (data.get("device") or {}).get("protocol","")
        _model = data.get("model_name") or data.get("scsi_model_name") or "?"
        _serial = data.get("serial_number") or (data.get("wwn") or {}).get("id") or os.path.basename(device)
        _id = re.sub(r"\s+","_",str(_serial))
        _rotation = data.get("rotation_rate")
        _is_ssd = _proto == "NVMe" or _rotation == 0 or (type(_rotation) == str and "Solid State" in _rotation)
        _type = "nvme" if _proto == "NVMe" else ("ssd" if _is_ssd else "hdd")
        _size = (data.get("user_capacity") or {}).get("bytes") or (data.get("nvme_total_capacity") or 0)
        _desc = "{0} {1} ({2}, {3:.0f} GB)".format(device,_model,_type,(_size or 0) / 1e9)
        _fix = self._disk_zfs_hint(device,zpool_status)
        _attrs = dict((_a.get("id"),_a) for _a in ((data.get("ata_smart_attributes") or {}).get("table") or []))
        _nvme = data.get("nvme_smart_health_information_log") or {}
        _disk_state = state.setdefault(_id,{})
        _status, _replace, _msgs, _perf = 0, 0, [], []
        _standby = data.get("_rc",0) == 2 and "standby" in json.dumps(data.get("smartctl",{})).lower()

        if "_error" in data:
            _status = 3
            _msgs.append(f"smartctl {device}: {data['_error']} - check a hanging disk/controller (dmesg), smartctl -a {device}")
        elif _standby:
            _msgs.append("disk in standby, counters not read")
        else:
            _passed = (data.get("smart_status") or {}).get("passed")
            _support = data.get("smart_support") or {}
            if _passed is True:
                _msgs.append("SMART PASSED")
            elif _passed is False:
                _status, _replace = 2, 2
                _msgs.append("SMART self-assessment FAILED - the disk reports an imminent failure")
            elif _support.get("available") is False:
                _status = 3
                _msgs.append("SMART not available (disk/controller delivers no data) - behind a RAID controller use smartctl -d, attach the disk directly (HBA/IT mode)")
            elif _support.get("enabled") is False:
                _status = 3
                _msgs.append(f"SMART is disabled on the disk - smartctl -s on {device}")
            else:
                _status = 3
                _errors = "; ".join(_m.get("string","") for _m in (data.get("smartctl") or {}).get("messages",[]) if _m.get("severity") == "error")
                _msgs.append(f"SMART result unknown{': ' + _errors if _errors else ''} - smartctl -a {device}")

        ## attributes below the vendor threshold; temperature is a cooling problem, not a defect
        _now_failing = [_a.get("name","?") for _a in _attrs.values() if _a.get("when_failed") == "now"]
        _hot = [_a for _a in _now_failing if "temp" in _a.lower()]
        _bad = [_a for _a in _now_failing if "temp" not in _a.lower()]
        if _bad:
            _status, _replace = 2, 2
            _msgs.append("attribute(s) below the vendor threshold: " + ",".join(sorted(_bad)))
        if _hot:
            _status = 2
            _msgs.append("temperature below the vendor threshold ({0}) - check cooling/airflow".format(",".join(sorted(_hot))))
        _past = [_a.get("name","?") for _a in _attrs.values() if _a.get("when_failed") == "past"]
        if _past:
            _msgs.append("below the threshold in the past: " + ",".join(sorted(_past)))

        ## NVMe spare: Checkmk is CRIT below the threshold, warn while it is close
        _spare, _spare_thr = _nvme.get("available_spare"), _nvme.get("available_spare_threshold")
        if type(_spare) == int and type(_spare_thr) == int:
            _perf.append(f"spare={_spare};{_spare_thr + self.NVME_SPARE_MARGIN};{_spare_thr};0;100")
            if _spare_thr <= _spare < _spare_thr + self.NVME_SPARE_MARGIN:
                _status, _replace = max(_status,1), max(_replace,1)
                _msgs.append(f"spare blocks {_spare}% only just above the threshold {_spare_thr}%")

        ## counters that only rise and Checkmk does not evaluate: a stable value is history, a rise warns for a week
        _counters = {}
        if 198 in _attrs:
            _counters["uncorr"] = ("uncorrectable sectors (198)",(_attrs[198].get("raw") or {}).get("value"))
        if "scsi_grown_defect_list" in data:
            _counters["scsi_defects"] = ("grown defects",data.get("scsi_grown_defect_list"))
        _errlog = data.get("scsi_error_counter_log") or {}
        _uncorr = [(_errlog.get(_k) or {}).get("total_uncorrected_errors") for _k in ("read","write","verify")]
        if any(type(_v) == int for _v in _uncorr):
            _counters["scsi_uncorr"] = ("uncorrected read/write errors",sum(_v for _v in _uncorr if type(_v) == int))
        for _key, (_label, _value) in _counters.items():
            if type(_value) != int:
                continue
            _perf.append(f"{_key}={_value};;;0")
            _old = _disk_state.get(_key)
            if not _old or _value < _old.get("value",_value):
                _old = {"value": _value,"time": 0,"before": _value} ## first run or reset: baseline
            elif _value > _old["value"]:
                _old = {"value": _value,"time": now,"before": _old["value"]}
            _disk_state[_key] = _old
            if _value == 0:
                continue
            if _old["time"] and now - _old["time"] < self.SMART_RECENT_DAYS * 86400:
                _status, _replace = max(_status,1), max(_replace,1)
                _msgs.append("{0} rose to {1} (before {2}, {3})".format(_label,_value,_old["before"],time.strftime("%d.%m. %H:%M",time.localtime(_old["time"]))))
            else:
                _msgs.append(f"{_value} {_label} (stable)")

        ## last self-test; aborted or interrupted is no failure (NVMe 1-4, ATA status 1-2)
        _ata_tests = (((data.get("ata_smart_self_test_log") or {}).get("standard") or {}).get("table")) or []
        _nvme_tests = (data.get("nvme_self_test_log") or {}).get("table") or []
        _test = None
        if _ata_tests:
            _st = _ata_tests[0].get("status") or {}
            _code = (_st.get("value",0) >> 4) if _st.get("value",0) > 15 else _st.get("value",0)
            _test = (_st.get("passed") is not True and 3 <= _code <= 8,_st.get("string",""),_ata_tests[0].get("lifetime_hours"))
        elif _nvme_tests:
            _result = _nvme_tests[0].get("self_test_result") or {}
            _test = (5 <= _result.get("value",0) <= 7,_result.get("string",""),_nvme_tests[0].get("power_on_hours"))
        if _test and _test[0]:
            _status, _replace = 2, 2
            _msgs.append(f"last self-test failed: {_test[1]} (at {_test[2]} power-on hours; a passing smartctl -t long {device} clears it)")
        if _replace == 2:
            _msgs.append(f"replace the disk - {_fix}")
        elif _replace == 1:
            _msgs.append(f"self-test smartctl -t long {device}, keep a spare - {_fix}")

        _temp = (data.get("temperature") or {}).get("current")
        _hours = (data.get("power_on_time") or {}).get("hours")
        if type(_temp) == int:
            _perf.append(f"temp={_temp};;;")
        if type(_hours) == int:
            _perf.append(f"power_on_hours={_hours};;;0")
        _ret = ['{0} "Disk {1} SMART" {2} {3}, {4}'.format(_status,_id,"|".join(_perf) or "-",", ".join(_msgs),_desc)]

        ## wearout of SSD/NVMe: remaining life with forecast
        if not _is_ssd:
            return _ret, 0
        _life, _source = self._disk_wear(data,_attrs,_nvme)
        if _life is None:
            if _standby:
                _ret.append(f'0 "Disk {_id} Wearout" - disk in standby, wearout not read, {_desc}')
            else:
                _ret.append(f'3 "Disk {_id} Wearout" - the disk reports no wearout value (no known SMART attribute) - check smartctl -x {device} or the vendor tool, {_desc}')
            return _ret, 1
        _history = [_h for _h in _disk_state.get("wear",[]) if _h[0] >= now - 400 * 86400]
        if not _history or _history[-1][1] != _life:
            _history.append([now,_life])
        _disk_state["wear"] = _history[-400:]
        _wstatus = 2 if _life <= self.WEAR_CRIT else (1 if _life <= self.WEAR_WARN else 0)
        _text = f"remaining life {_life}% (from {_source})"
        _window = [_h for _h in _history if _h[0] >= now - self.FORECAST_WINDOW_DAYS * 86400]
        if _window:
            _days = (now - _window[0][0]) / 86400
            _drop = _window[0][1] - _life
            if _days >= self.FORECAST_MIN_DAYS and _drop >= self.FORECAST_MIN_DROP:
                _forecast = _life / (_drop / _days)
                _text += f", forecast 0% in about {_forecast:.0f} days"
                if _forecast < self.FORECAST_CRIT_DAYS:
                    _wstatus = 2
                elif _forecast < self.FORECAST_WARN_DAYS:
                    _wstatus = max(_wstatus,1)
        _wperf = f"life_remaining={_life};{self.WEAR_WARN};{self.WEAR_CRIT};0;100"
        if type(_nvme.get("data_units_written")) == int:
            _written = _nvme["data_units_written"] * 512000
            _wperf += f"|data_written={_written}B;;;0"
            _text += f", written {_written / 1e12:.1f} TB"
        if _wstatus:
            _text += f" - order a spare disk and plan the replacement - {_fix}"
        _ret.append(f'{_wstatus} "Disk {_id} Wearout" {_wperf} {_text}, {_desc}')
        return _ret, 1

    def checklocal_acmeclient(self):
        _ret = []
        _now = time.time()
        try:
            _acmecerts = self._config_reader().get("OPNsense").get("AcmeClient").get("certificates").get("certificate")
            if type(_acmecerts) == dict:
                _acmecerts = [_acmecerts]
        except:
            _acmecerts = []
        for _cert_info in _acmecerts:
            if _cert_info.get("enabled") != "1":
                continue
            if not _cert_info.get("description"):
                _cert_info["description"] = _cert_info.get("name","unknown")
            _certificate = self._get_certificate(_cert_info.get("certRefId"))
            _cert_info["status"] = 1
            if _certificate:
                if type(_certificate) != dict:
                    _certificate = {}
                _expiredays = _certificate.get("not_valid_after",_now) - _now
                _not_valid_before = _certificate.get("not_valid_before",_cert_info.get("lastUpdate"))
                _certificate_age = _now - int(_not_valid_before if _not_valid_before else _now)
                _cert_info["age"] = int(_certificate_age)
                if _cert_info.get("statusCode") == "200":
                    if _certificate_age > float(_cert_info.get("renewInterval","inf")):
                        _cert_info["status"] = 0
                if _expiredays < 10:
                    _cert_info["status"] = 2
                _cert_info["issuer"] = _certificate.get("issuer")
                _cert_info["lastupdatedate"] = time.strftime("%d.%m.%Y",time.localtime(int(_cert_info.get("lastUpdate",0))))
                _cert_info["expiredate"] = time.strftime("%d.%m.%Y",time.localtime(_certificate.get("not_valid_after",0)))
                _ret.append("{status} \"ACME Cert: {description}\" age={age} Last Update: {lastupdatedate} Status: {statusCode} Cert expire: {expiredate}".format(**_cert_info))
            else:
                if _cert_info.get("statusCode") == "100":
                    _ret.append("1 \"ACME Cert: {description}\" age=0 Status: pending".format(**_cert_info))
                else:
                    _ret.append("2 \"ACME Cert: {description}\" age=0 Error Status: {statusCode}".format(**_cert_info))
        return _ret

    def _read_nginx_socket(self):
        session = requests.Session()
        session.mount("http://nginx/vts", NginxAdapter())
        response = session.get("http://nginx/vts")
        return response.json()

    def checklocal_nginx(self):
        _ret = []
        _config = self._config_reader().get("OPNsense").get("Nginx")
        if type(_config) != dict:
            return []
        if _config.get("general",{}).get("enabled") != "1":
            return []

        try:        
            _data = self._read_nginx_socket()
        except (requests.exceptions.ConnectionError,FileNotFoundError):
            _data = {}
            pass ## no socket

        _uptime = _data.get("loadMsec",0)/1000
        if _uptime > 0:
            _starttime = datetime.fromtimestamp(_uptime).strftime("%d.%m.%Y %H:%M")
            _uptime = time.time() - _uptime
            _ret.append(f"0 \"Nginx Uptime\" uptime={_uptime} Up since {_starttime}")
        else:
            _ret.append("2 \"Nginx Uptime\" uptime=0 Down")

        _upstream_config = _config.get("upstream")
        _location_config = _config.get("location")
        if type(_upstream_config) != list:
            _upstream_config = [_upstream_config] if _upstream_config else []
        _upstream_config = dict(map(lambda x: (x.get("@uuid"),x),_upstream_config))
        if type(_location_config) != list:
            _location_config = [_location_config] if _location_config else []

        _upstream_data = _data.get("upstreamZones",{})
        
        for _location in _location_config:
            _upstream = _upstream_config.get(_location.get("upstream","__"))
            _location["upstream_name"] = ""
            if _upstream:
                _location["upstream_name"] = _upstream.get("description")
                _uuid = "upstream{0}".format(_upstream.get("@uuid","").replace("-",""))
                _upstream_info = _upstream_data.get(_uuid)
                if not _upstream_info:
                    _ret.append("1 \"Nginx Location: {description}\" connections=0|if_in_octets=0|if_out_octets=0 Upstream: {upstream_name} no Data".format(**_location))
                    continue
            else:
                _ret.append("1 \"Nginx Location: {description}\" connections=0|if_in_octets=0|if_out_octets=0 No Upstream".format(**_location))
                continue
            _location["requestCounter"] = 0
            _location["inBytes"] = 0
            _location["outBytes"] = 0
            _isup = 0
            for _server in _upstream_info:
                if _server.get("down") == False:
                    _isup +=1
                for _key in ("requestCounter","inBytes","outBytes"):
                    _location[_key] += _server.get(_key,0)

            if _isup > 0:
                _available_upstreams = len(_upstream_info)
                _location["available_upstream"] = "{0}/{1}".format(_isup,_available_upstreams)
                if _available_upstreams == _isup:
                    _ret.append("0 \"Nginx Location: {description}\" connections={requestCounter}|if_in_octets={inBytes}|if_out_octets={outBytes} Upstream: {upstream_name} OK".format(**_location))
                else:
                    _ret.append("1 \"Nginx Location: {description}\" connections={requestCounter}|if_in_octets={inBytes}|if_out_octets={outBytes} Upstream: {upstream_name} {available_upstream} OK".format(**_location))
            else:
                _ret.append("2 \"Nginx Location: {description}\" connections={requestCounter}|if_in_octets={inBytes}|if_out_octets={outBytes} Upstream: {upstream_name} down".format(**_location))
        return _ret

    def check_haproxy(self):
        _ret = ["<<<haproxy:sep(44)>>>"]
        _path = "/var/run/haproxy.socket"
        try:
            _haproxy_servers = dict(map(lambda x: (x.get("@uuid"),x),self._config_reader().get("OPNsense").get("HAProxy").get("servers").get("server")))
            _healthcheck_servers = []
            for _backend in self._config_reader().get("OPNsense").get("HAProxy").get("backends").get("backend"):
                if _backend.get("healthCheckEnabled") == "1" and _backend.get("healthCheck") != None:
                    for _server_id in _backend.get("linkedServers","").split(","):
                        _server = _haproxy_servers.get(_server_id)
                        _healthcheck_servers.append("{0},{1}".format(_backend.get("name",""),_server.get("name","")))
        except:
            return []
        if os.path.exists(_path):
            _sock = socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            _sock.connect(_path)
            _sock.send("show stat\n".encode("utf-8"))
            _data = ""
            while True:
                _sockdata = _sock.recv(4096)
                if not _sockdata:
                    break
                _data += _sockdata.decode("utf-8")
            
            for _line in _data.split("\n"):
                _linedata = _line.split(",")
                if len(_linedata) < 33:
                    continue
                #pprint(list(enumerate(_linedata)))
                if _linedata[32] == "2":
                    if "{0},{1}".format(*_linedata) not in _healthcheck_servers:
                        continue ## ignore backends check disabled
                _ret.append(_line)
        return _ret

    def check_smartinfo(self):
        if not os.path.exists("/usr/local/sbin/smartctl"):
            return []
        REGEX_DISCPATH = re.compile(r"(sd[a-z]+|da[0-9]+|nvme[0-9]+|ada[0-9]+)$")
        _ret = ["<<<disk_smart_info:sep(124)>>>"]
        for _dev in filter(lambda x: REGEX_DISCPATH.match(x),os.listdir("/dev/")):
            try:
                _ret.append(str(smart_disc(_dev)))
            except:
                pass
        return _ret

    def check_ipmi(self):
        if not os.path.exists("/usr/local/bin/ipmitool"):
            return []
        _out = self._run_prog("ipmitool sensor list")
        _ipmisensor = re.findall(r"^(?!.*\sna\s.*$).*",_out,re.M)
        if _ipmisensor:
            return ["<<<ipmi:sep(124)>>>"] + _ipmisensor
        return []

    def check_apcupsd(self):
        if self._config_reader().get("OPNsense",{}).get("apcupsd",{}).get("general",{}).get("Enabled") != "1":
            return []
        _ret = ["<<<apcaccess:sep(58)>>>"]
        _ret.append("[[apcupsd.conf]]")
        _ret.append(self._run_prog("apcaccess").strip())
        return _ret

    def check_df(self):
        _ret = ["<<<df>>>"]
        _ret += self._run_prog("df -kTP -t ufs").split("\n")[1:]
        return _ret

    def check_ssh(self):
        if self._config_reader().get("system",{}).get("ssh",{}).get("enabled") != "enabled":
            return []
        _ret = ["<<<sshd_config>>>"]
        _ret += self._run_cache_prog("sshd -T").splitlines()
        return _ret

    def check_kernel(self):
        _ret = ["<<<kernel>>>"]
        _out = self._run_prog("sysctl vm.stats",timeout=10)
        _kernel = dict([_v.split(": ") for _v in _out.split("\n") if len(_v.split(": ")) == 2])
        _ret.append("{0:.0f}".format(time.time()))
        _ret.append("cpu {0} {1} {2} {4} {3}".format(*(self._run_prog("sysctl -n kern.cp_time","").split(" "))))
        _ret.append("ctxt {0}".format(_kernel.get("vm.stats.sys.v_swtch")))
        _sum = sum(map(lambda x: int(x[1]),(filter(lambda x: x[0] in ("vm.stats.vm.v_forks","vm.stats.vm.v_vforks","vm.stats.vm.v_rforks","vm.stats.vm.v_kthreads"),_kernel.items()))))
        _ret.append("processes {0}".format(_sum))
        return _ret

    def check_temperature(self):
        _ret = ["<<<lnx_thermal:sep(124)>>>"]
        _out = self._run_prog("sysctl dev.cpu",timeout=10)
        _cpus = dict([_v.split(": ") for _v in _out.split("\n") if len(_v.split(": ")) == 2])
        _cpu_temperatures = list(map(
            lambda x: float(x[1].replace("C","")),
            filter(
                lambda x: x[0].endswith("temperature"),
                _cpus.items()
            )
        ))
        if _cpu_temperatures:
            _cpu_temperature = int(max(_cpu_temperatures) * 1000)
            _ret.append(f"CPU|enabled|unknown|{_cpu_temperature}")
        
        _count = 0
        for _tempsensor in self._available_sysctl_temperature_list:
            _out = self._run_prog(f"sysctl -n {_tempsensor}",timeout=10)
            if _out:
                try:
                    _zone_temp = int(float(_out.replace("C","")) * 1000)
                except ValueError:
                    _zone_temp = None
                if _zone_temp:
                    if _tempsensor.find(".pchtherm.") > -1:
                        _ret.append(f"thermal_zone{_count}|enabled|unknown|{_zone_temp}|111000|critical|108000|passive")
                    else:
                        _ret.append(f"thermal_zone{_count}|enabled|unknown|{_zone_temp}")
                    _count += 1
        if len(_ret) < 2:
           return []
        return _ret

    def check_mem(self):
        _ret = ["<<<statgrab_mem>>>"]
        _pagesize = int(self._run_prog("sysctl -n hw.pagesize"))
        _out = self._run_prog("sysctl vm.stats",timeout=10)
        _mem = dict(map(lambda x: (x[0],int(x[1])) ,[_v.split(": ") for _v in _out.split("\n") if len(_v.split(": ")) == 2]))
        _mem_cache = _mem.get("vm.stats.vm.v_cache_count") * _pagesize
        _mem_free = _mem.get("vm.stats.vm.v_free_count") * _pagesize
        _mem_inactive = _mem.get("vm.stats.vm.v_inactive_count") * _pagesize
        _mem_total = _mem.get("vm.stats.vm.v_page_count") * _pagesize
        _mem_avail = _mem_inactive + _mem_cache + _mem_free
        _mem_used = _mem_total - _mem_avail # fixme mem.hw
        _ret.append("mem.cache {0}".format(_mem_cache))
        _ret.append("mem.free {0}".format(_mem_free))
        _ret.append("mem.total {0}".format(_mem_total))
        _ret.append("mem.used {0}".format(_mem_used))
        _ret.append("swap.free 0")
        _ret.append("swap.total 0")
        _ret.append("swap.used 0")
        return _ret

    def check_zpool(self):
        _ret = ["<<<zpool_status>>>"]
        try:
            for _line in self._run_prog("zpool status -x").split("\n"):
                if _line.find("errors: No known data errors") == -1:
                    _ret.append(_line)
        except:
            return []
        return _ret

    def check_zfs(self):
        _ret = ["<<<zfsget>>>"]
        _ret.append(self._run_prog("zfs get -t filesystem,volume -Hp name,quota,used,avail,mountpoint,type"))
        _ret.append("[df]")
        _ret.append(self._run_prog("df -kP -t zfs"))
        _ret.append("<<<zfs_arc_cache>>>")
        _ret.append(self._run_prog("sysctl -q kstat.zfs.misc.arcstats").replace("kstat.zfs.misc.arcstats.","").replace(": "," = ").strip())
        return _ret

    def check_mounts(self):
        _ret = ["<<<mounts>>>"]
        _ret.append(self._run_prog("mount -p -t ufs").strip())
        return _ret

    def check_cpu(self):
        _ret = ["<<<cpu>>>"]
        _loadavg = self._run_prog("sysctl -n vm.loadavg").strip("{} \n")
        _proc = self._run_prog("top -b -n 1").split("\n")[1].split(" ")
        _proc = "{0}/{1}".format(_proc[3],_proc[0])
        _lastpid = self._run_prog("sysctl -n kern.lastpid").strip(" \n")
        _ncpu = self._run_prog("sysctl -n hw.ncpu").strip(" \n")
        _ret.append(f"{_loadavg} {_proc} {_lastpid} {_ncpu}")
        return _ret

    def check_netctr(self):
        _ret = ["<<<netctr>>>"]
        _out = self._run_prog("netstat -inb")
        for _line in re.finditer(r"^(?!Name|lo|plip)(?P<iface>\w+)\s+(?P<mtu>\d+).*?Link.*?\s+.*?\s+(?P<inpkts>\d+)\s+(?P<inerr>\d+)\s+(?P<indrop>\d+)\s+(?P<inbytes>\d+)\s+(?P<outpkts>\d+)\s+(?P<outerr>\d+)\s+(?P<outbytes>\d+)\s+(?P<coll>\d+)$",_out,re.M):
            _ret.append("{iface} {inbytes} {inpkts} {inerr} {indrop} 0 0 0 0 {outbytes} {outpkts} {outerr} 0 0 0 0 0".format(**_line.groupdict()))
        return _ret

    def check_ntp(self):
        _ret = ["<<<ntp>>>"]
        for _line in self._run_prog("ntpq -np",timeout=30).split("\n")[2:]:
            if _line.strip():
                _ret.append("{0} {1}".format(_line[0],_line[1:]))
        return _ret

    def check_tcp(self):
        _ret = ["<<<tcp_conn_stats>>>"]
        _out = self._run_prog("netstat -na")
        counts = Counter(re.findall(r"ESTABLISHED|LISTEN",_out))
        for _key,_val in counts.items():
            _ret.append(f"{_key} {_val}")
        return _ret

    def check_ps(self):
        _ret = ["<<<ps>>>"]
        _out = self._run_prog("ps ax -o state,user,vsz,rss,pcpu,command")
        for _line in re.finditer(r"^(?P<stat>\S+)\s+(?P<user>\S+)\s+(?P<vsz>\d+)\s+(?P<rss>\d+)\s+(?P<cpu>[\d.]+)\s+(?P<command>.*)$",_out,re.M):
            _ret.append("({user},{vsz},{rss},{cpu}) {command}".format(**_line.groupdict()))
        return _ret

    def check_uptime(self):
        _ret = ["<<<uptime>>>"]
        _uptime_sec = time.time() - int(self._run_prog("sysctl -n kern.boottime").split(" ")[3].strip(" ,"))
        _idle_sec = re.findall(r"(\d+):[\d.]+\s+\[idle\]",self._run_prog("ps axw"))[0]
        _ret.append(f"{_uptime_sec} {_idle_sec}")
        return _ret

    def do_inventory(self):
        _ret = []
        _persist = int(time.time()) + self.expire_inventory + 600
        if os.path.exists("/sbin/dmidecode") or os.path.exists("/usr/local/sbin/dmidecode") :
            _ret += [f"<<<dmidecode:sep(58):persist({_persist})>>>"]
            _ret += self._run_cache_prog("dmidecode -q",7200).replace("\t",":").splitlines()
        _ret += [f"<<<lnx_distro:sep(124):persist({_persist})>>>"]
        if os.path.exists("/etc/os-release"):
            _ret.append("[[[/etc/os-release]]]")
            _ret.append(open("/etc/os-release","rt").read().replace("\n","|"))
        else:
            try:
                _ret.append("[[[/etc/os-release]]]")
                _ret += list(map(lambda x: 'Name={0}|VERSION="{1}"|VERSION_ID="{2}"|ID=freebsd|PRETTY_NAME="{0} {1}"'.format(x[0],x[1],x[1].split("-")[0]),re.findall(r"(\w+)\s([\w.-]+)\s(\d+)",self._run_cache_prog("uname -rsK",1200))))
            except:
                raise
        _ret += [f"<<<lnx_packages:sep(124):persist({_persist})>>>"]
        _system = platform.machine()
        _ret += list(map(lambda x: f"{{0}}|{{1}}|{_system}|freebsd|{{2}}|install ok installed".format(*x),re.findall(r"(\S+)-([0-9][0-9a-z._,-]+)\s*(.*)",self._run_cache_prog("pkg info",1200),re.M)))
        return _ret

    def _run_prog(self,cmdline="",*args,shell=False,timeout=60,ignore_error=False):
        if type(cmdline) == str:
            _process = shlex.split(cmdline,posix=True)
        else:
            _process = cmdline
        try:
            return subprocess.check_output(_process,encoding="utf-8",shell=shell,stderr=subprocess.DEVNULL,timeout=timeout)
        except subprocess.CalledProcessError as e:
            if ignore_error:
                return e.stdout
            return ""
        except subprocess.TimeoutExpired:
            return ""

    def _run_cache_prog(self,cmdline="",cachetime=10,*args,shell=False,ignore_error=False):
        if type(cmdline) == str:
            _process = shlex.split(cmdline,posix=True)
        else:
            _process = cmdline
        _process_id = "".join(_process)
        _runner = self._check_cache.get(_process_id)
        if _runner == None:
            _runner = checkmk_cached_process(_process,shell=shell,ignore_error=ignore_error)
            self._check_cache[_process_id] = _runner
        return _runner.get(cachetime)

class checkmk_cached_process(object):
    def __init__(self,process,shell=False,ignore_error=False):
        self._processs = process
        self._islocal = os.path.dirname(process[0]).startswith(LOCALDIR)
        self._shell = shell
        self._ignore_error = ignore_error
        self._mutex = threading.Lock()
        with self._mutex:
            self._data = (0,"")
            self._thread = None

    def _runner(self,timeout):
        try:
            _data = subprocess.check_output(self._processs,shell=self._shell,encoding="utf-8",stderr=subprocess.DEVNULL,timeout=timeout)
        except subprocess.CalledProcessError as e:
            if self._ignore_error:
                _data = e.stdout
            else:
                _data = ""
        except subprocess.TimeoutExpired:
            _data = ""
        with self._mutex:
            self._data = (int(time.time()),_data)
            self._thread = None

    def get(self,cachetime):
        with self._mutex:
            _now = time.time()
            _mtime = self._data[0]
        if _now - _mtime > cachetime or cachetime == 0:
            if not self._thread:
                if cachetime > 0:
                    _timeout = cachetime*2-1
                else:
                    _timeout = None
                with self._mutex:
                    self._thread = threading.Thread(target=self._runner,args=[_timeout])
                self._thread.start()

            self._thread.join(30) ## waitmax
        with self._mutex:
            _mtime, _data = self._data
        if not _data.strip():
            return ""
        if self._islocal:
            _data = "".join([f"cached({_mtime},{cachetime}) {_line}" for _line in _data.splitlines(True) if len(_line.strip()) > 0])
        else:
            _data = re.sub(r"\B[<]{3}(.*?)[>]{3}\B",f"<<<\\1:cached({_mtime},{cachetime})>>>",_data)
        return _data

class checkmk_server(TCPServer,checkmk_checker):
    address_family = socket.AF_INET6
    def __init__(self,port,pidfile,onlyfrom=None,encrypt=None,skipcheck=None,skipservice=None,skipcert=None,netbird_idle=None,expire_inventory=0,tenants=None,configfile=None,cli_options=None,**kwargs):
        self.tcp_port = port
        self.pidfile = pidfile
        self._apply_options(onlyfrom=onlyfrom,encrypt=encrypt,skipcheck=skipcheck,skipservice=skipservice,skipcert=skipcert,netbird_idle=netbird_idle,tenants=tenants)
        ## a changed config file is applied by the running daemon (RELOADABLE_OPTIONS), see _reload_config
        self.configfile = configfile
        self._cli_options = cli_options if cli_options is not None else {}
        self._config_mtime = self._get_config_mtime()
        self._available_sysctl_list = self._run_prog("sysctl -aN").split()
        self._available_sysctl_temperature_list = list(filter(lambda x: x.lower().find("temperature") > -1 and x.lower().find("cpu") == -1,self._available_sysctl_list))
        self.expire_inventory = expire_inventory
        self._mutex = threading.Lock()
        self.user = pwd.getpwnam("root")
        self.allow_reuse_address = True
        self.taskrunner = checkmk_taskrunner(self)
        TCPServer.__init__(self,("",port),checkmk_handler,bind_and_activate=False)

    def _apply_options(self,onlyfrom=None,encrypt=None,skipcheck=None,skipservice=None,skipcert=None,netbird_idle=None,tenants=None):
        ## onlyfrom set: only these addresses, without a valid address nobody (fail closed)
        self.onlyfrom = parse_ip_list(onlyfrom,"onlyfrom",networks=True) if onlyfrom is not None else None
        if self.onlyfrom == []:
            log("onlyfrom contains no valid address, all connections are rejected","warning")
        self.encrypt = encrypt or None
        self.skipcheck = [_c.strip() for _c in skipcheck.split(",") if _c.strip()] if skipcheck else []
        self.skipservice = [_s.strip().lower() for _s in skipservice.split(",") if _s.strip()] if skipservice else []
        self.skipcert = [_s.strip().lower() for _s in skipcert.split(",") if _s.strip()] if skipcert else []
        self.netbird_idle = (netbird_idle or "ok").strip().lower()
        if self.netbird_idle not in ("ok","warn","crit"):
            log(f"netbird_idle: '{netbird_idle}' unknown, use ok, warn or crit","warning")
            self.netbird_idle = "ok"
        self.tenants = self._get_tenants(tenants) if type(tenants) == str else {}

    def _get_config_mtime(self):
        try:
            return os.stat(self.configfile).st_mtime if self.configfile else 0
        except OSError:
            return 0

    def _reload_config(self):
        ## command line options are the base, the config file overrides them (encrypt: command line wins)
        _mtime = self._get_config_mtime()
        if _mtime == self._config_mtime:
            return
        self._config_mtime = _mtime
        _options = {_key: self._cli_options.get(_key) for _key in RELOADABLE_OPTIONS}
        for _key, _value in (read_config(self.configfile) if _mtime else {}).items():
            if _key in RELOADABLE_OPTIONS and not (_key == "encrypt" and self._cli_options.get("encrypt") is not None):
                _options[_key] = _value
        self._apply_options(**_options)
        log(f"{self.configfile} changed, options reloaded (port and directories need a restart)")

    def _get_tenants(self,tenants):
        _ret = {}
        for _tenant in tenants.split(","):
            _addr,_,_secret = _tenant.partition("#")
            if not _addr.strip():
                continue
            _ip = client_ip(_addr)
            if not _ip:
                log(f"tenants: ignoring '{_addr.strip()}', only IPv4 and IPv6 addresses are allowed","warning")
                continue
            _ret[_ip] = _secret or None
        return _ret

    def verify_request(self, request, client_address):
        self._reload_config()
        _client = client_ip(client_address[0])
        if self.onlyfrom is not None and not ip_allowed(_client,self.onlyfrom) and _client not in self.tenants.keys():
            log(f"Client {_client} not allowed","warn")
            return False
        return True

    def _change_user(self):
        _, _, _uid, _gid, _, _, _ = self.user
        if os.getuid() != _uid:
            os.setgid(_gid)
            os.setuid(_uid)

    def server_start(self):
        log("starting checkmk_agent")
        self.taskrunner.start()
        signal.signal(signal.SIGTERM, self._signal_handler)
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGHUP, self._signal_handler)
        self._change_user()
        try:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, False)
            self.server_bind()
            self.server_activate()
        except:
            self.server_close()
            raise
        try:
            self.serve_forever()
        except KeyboardInterrupt:
            sys.stdout.flush()
            sys.stdout.write("\n")
            pass

    def cmkclient(self,checkoutput="127.0.0.1",port=None,encrypt=None,**kwargs):
        _family = socket.AF_INET6 if "AF_INET" not in set(map(lambda x: x[0].name,socket.getaddrinfo(checkoutput,None))) else socket.AF_INET
        _sock = socket.socket(_family,socket.SOCK_STREAM)
        _sock.settimeout(3)
        try:
            _sock.connect((checkoutput,port))
            _sock.settimeout(None)
            _msg = b""
            while True:
                _data = _sock.recv(2048)
                if not _data:
                    break
                _msg += _data
        except TimeoutError:
            sys.stderr.write("timeout\n")
            sys.stderr.flush()
            sys.exit(1)

        if _msg[:2] == b"03":
            if encrypt:
                return self.decrypt_msg(_msg,encrypt)
            else:
                pprint(repr(_msg[:2]))
                return "missing key"
        return _msg.decode("utf-8")

    def _signal_handler(self,signum,*args):
        if signum in (signal.SIGTERM,signal.SIGINT):
            log("stopping checkmk_agent")
            threading.Thread(target=self.shutdown,name='shutdown').start()
            sys.exit(0)

    def daemonize(self):
        try:
            pid = os.fork()
            if pid > 0:
                ## first parent
                sys.exit(0)
        except OSError as e:
            sys.stderr.write("Fork failed\n")
            sys.stderr.flush()
            sys.exit(1)
        os.chdir("/")
        os.setsid()
        os.umask(0)
        try:
            pid = os.fork()
            if pid > 0:
                ## second
                sys.exit(0)
        except OSError as e:
            sys.stderr.write("Fork 2 failed\n")
            sys.stderr.flush()
            sys.exit(1)
        sys.stdout.flush()
        sys.stderr.flush()
        self._redirect_stream(sys.stdin,None)
        self._redirect_stream(sys.stdout,None)
        self._redirect_stream(sys.stderr,None)
        with open(self.pidfile,"wt") as _pidfile:
            _pidfile.write(str(os.getpid()))
        os.chown(self.pidfile,self.user[2],self.user[3])
        try:
            self.server_start()
        finally:
            try:
                os.remove(self.pidfile)
            except:
                pass
        
    @staticmethod
    def _redirect_stream(system_stream,target_stream):
        if target_stream is None:
            target_fd = os.open(os.devnull, os.O_RDWR)
        else:
            target_fd = target_stream.fileno()
        os.dup2(target_fd, system_stream.fileno())

    def __del__(self):
        pass ## todo

BLACKLISTS =  [
    'all.s5h.net',
    'aspews.ext.sorbs.net',
    'b.barracudacentral.org',
    'bl.nordspam.com',
    'blackholes.five-ten-sg.com',
    'blacklist.woody.ch',
    'bogons.cymru.com',
    'cbl.abuseat.org',
    'combined.abuse.ch',
    'combined.rbl.msrbl.net',
    'db.wpbl.info',
    'dnsbl-2.uceprotect.net',
    'dnsbl-3.uceprotect.net',
    'dnsbl.cyberlogic.net',
    'dnsbl.sorbs.net',
    'drone.abuse.ch',
    'dul.ru',
    'images.rbl.msrbl.net',
    'ips.backscatterer.org',
    'ix.dnsbl.manitu.net',
    'korea.services.net',
    'matrix.spfbl.net',
    'phishing.rbl.msrbl.net',
    'proxy.bl.gweep.ca',
    'proxy.block.transip.nl',
    'psbl.surriel.com',
    'rbl.interserver.net',
    'relays.bl.gweep.ca',
    'relays.bl.kundenserver.de',
    'relays.nether.net',
    'residential.block.transip.nl',
    'singular.ttk.pte.hu',
    'spam.dnsbl.sorbs.net',
    'spam.rbl.msrbl.net',
    'spambot.bls.digibase.ca',
    'spamlist.or.kr',
    'spamrbl.imp.ch',
    'spamsources.fabel.dk',
    'ubl.lashback.com',
    'virbl.bit.nl',
    'virus.rbl.msrbl.net',
    'virus.rbl.jp',
    'wormrbl.imp.ch',
    'z.mailspike.net',
    'zen.spamhaus.org'
]


class checkmk_resolver(object):
    def __init__(self,nameserver="127.0.0.1"):
        self._ub_ctx = unbound.ub_ctx()
        self._ub_ctx.add_ta_file("/var/unbound/root.key")
        self._ub_ctx.set_fwd(nameserver)
        self._ub_ctx.set_option("qname-minimisation:", "yes")

    def dns_reverseip(self,ipaddr,tld=False):
        _addr = ipaddress.ip_address(ipaddr)
        if tld:
            return _addr.reverse_pointer
        return ".".join(_addr.reverse_pointer.split(".")[:-2])

    def resolve(self,hostname,rrtype="A",secure=True):
        rrtype = rrtype.upper()
        _rrtype_code = getattr(unbound,f"RR_TYPE_{rrtype}",None)
        if not _rrtype_code:
            return False,None
        if _rrtype_code == 12: #PTR
            hostname = self.dns_reverseip(str(hostname),tld=True)
        _status, _results = self._ub_ctx.resolve(hostname,_rrtype_code)
        _is_secure = bool(_results.secure)
        if _status == 0 and _results.havedata:
            if _rrtype_code == 1: # A
                return _is_secure, list(map(lambda x: ipaddress.IPv4Address(x),_results.data.address_list))
            if _rrtype_code in (2,12): # NS, PTR
                return _is_secure, list(map(lambda x: x.strip("."),_results.data.domain_list))
            if _rrtype_code == 16: #TXT/SPF
                _data = list(map(lambda x: x[1:].decode("ascii",errors="ignore"),_results.data.raw))
                if rrtype == "SPF":
                    return _is_secure,list(filter(lambda x: x.startswith("v=spf1"),_data))
                return _is_secure, _data
            if _rrtype_code == 15: # MX
                return _is_secure, _results.data.mx_list
            if _rrtype_code == 28: # AAAA
                return _is_secure, list(map(lambda x: ipaddress.IPv6Address(int(b2a_hex(x),16)),_results.data.raw))
            if _rrtype_code == 52: # TLSA
                _parsed_results = []
                for _hexresult in map(lambda x: b2a_hex(x),_results.data.raw):
                    _parsed_results.append((int(_hexresult[0:2],16),int(_hexresult[2:4],16),int(_hexresult[4:6],16), _hexresult[6:].decode("ascii")))
                return _is_secure, _parsed_results

            return _is_secure,_results.data.raw
        return _is_secure,[]


class checkmk_task(object):
    def __init__(self,id,config):
        self._mutex = threading.RLock()
        self.id = id
        self.config = config
        self.lastmodified = time.time()
        self.piggyback = config.get("piggyback","")
        self.type = config.get("type")
        _tenant = config.get("tenant")
        self.tenant = _tenant.split(",") if type(_tenant) == str else []
        self.interval = int(config.get("interval","3600"))
        self.nextrun = time.time()
        self.error = None
        self._data = ""
        self._thread = None

    @property
    def get_piggyback(self): ## namen mit host prefixen
        with self._mutex:
            return self.piggyback

    def update(self,config):
        with self._mutex:
            self.interval = int(config.get("interval","3600"))
            self.piggyback = config.get("piggyback")
            _tenant = config.get("tenant")
            self.tenant =  _tenant.split(",") if type(_tenant) == str else []
            self.config = config
            _now = time.time()
            self.lastmodified = _now
            if self.nextrun < _now:
                self.nextrun = _now + self.interval

    def run(self):
        _t = None
        with self._mutex:
            if self._thread == None:
                self.error = None
                _t = threading.Thread(target=self._run,name=self.id)
                _t.daemon = True
                self._thread = _t
                self.nextrun = time.time() + self.interval
        if _t:
            _t.start()

    def _run(self):
        try:
            _function = getattr(self,f"_{self.type}")
            if _function:
                _data = _function()
                with self._mutex:
                    self._data = _data
        finally:
            with self._mutex:
                self._thread = None

    def _nmap(self):
        host = self.config.get("hostname")
        service = self.config.get("service","")
        if not host:
            return "<<<nmap>>>\n<nohostname />\n"
        port = self.config.get("port","")
        if port:
            port = port + ","
        scanoptions = f"-sS -sU -p{port}U:53,67,123,111,137,138,161,427,500,623,1645,1646,1812,1813,4500,5060,5353,T:21,22,23,25,53,80,88,135,139,389,443,444,445,465,485,514,593,623,636,902,1433,1720,3128,3129,3268,3269,3389,5060,5900,5988,5989,6556,8000,8006,8010,8080,8084,8300,8443"
        _proc_args = (["nmap","-Pn","-R","--disable-arp-ping","--open","--noninteractive","-oX","-"] + shlex.split(scanoptions) + [host])
        try:
            _data = subprocess.check_output(_proc_args,shell=False,encoding="utf-8",stderr=subprocess.DEVNULL,timeout=300)
        except subprocess.CalledProcessError as e:
            with self._mutex:
                self.error = e.stdout
                _data = ""
        except subprocess.TimeoutExpired:
            _data = ""
        _now = int(time.time())
        _results = []
        for _port in re.finditer(r"<port protocol=\"(?P<proto>tcp|udp)\"\sportid=\"(?P<port>\d+)\".*?state=\"(?P<state>[\w|]+)\"\sreason=\"(?P<reason>[\w-]+)\"(?:.*?name=\"(?P<protoname>[\w-]+)\")*.*</port>",_data):
            _results.append(_port.groupdict())
        
        _ret = {
            "host"      : host,
            "service"   : service,
            "ports"     : _results
        }
        return f"<<<nmap:sep(0):cached({_now},{self.interval*2})>>>\n" + json.dumps(_ret) + "\n<<<>>>"

    def _dummy(self):
        _now = int(time.time())
        return f"<<<local:sep(0)>>>\ncached({_now},{self.interval*2}) 0 Dummy - Test\n<<<>>>"

    def _cmk(self):
        _now = int(time.time())
        return f"<<<check_mk:cached({_now},{self.interval*2})>>>\nAgentOS: Task\nVersion: {__VERSION__}\n<<<>>>"

    def _proxy(self):
        host = self.config.get("hostname")
        port = self.config.get("port","6556")
        if not self.piggyback:
            self.piggyback = host
        _data = ""
        

    def _speedtest(self):
        pass

    def _ssh(self):
        pass

    def _domain(self):
        _domain = self.config.get("domain")
        _dns = checkmk_resolver()
        _dnssec,_soa = _dns.resolve(_domain,"SOA")
        _resultcheck = {
            "DOMAIN": _domain,
            "DNSSEC": _dnssec,
            "SOA"   : repr(_soa),
            "NS"    : [],
            "MX"    : [],
            "TLSA"  : []
        }
        for _ns in _dns.resolve(_domain,"NS")[1]:
            for _ipversion in ("A","AAAA"):
                _ips = _dns.resolve(_ns,_ipversion)[1]
                if not _ips:
                    continue
                _ip = str(_ips[0])
                _resultcheck["NS"].append([_ns,_ip])

        for _prio,_mx in _dns.resolve(_domain,"MX")[1]:
            _mx = _mx.strip(".")
            _, _tlsa = _dns.resolve(f"_25._tcp.{_mx}","TLSA")
            for _ipversion in ("A","AAAA"):
                _ips = _dns.resolve(_mx,_ipversion)[1]
                if not _ips:
                    continue
                _ip = str(_ips[0])
                _,_ptr = _dns.resolve(_ip,"PTR")
                _sock,_banner = self.smtpconnect(_mx,_ip)
                _cert_chain = ["",""]
                if hasattr(_sock,"get_peer_cert_chain"):
                    _cert_chain = _sock.get_peer_cert_chain()
                _resultcheck["MX"].append([
                    _mx,
                    _prio,
                    _ip,
                    "".join(_ptr),
                    self.getcertinfo(_cert_chain[0],tlsa=_tlsa,usage=3),
                    self.getcertinfo(_cert_chain[1:],tlsa=_tlsa,usage=2),
                    _banner
                ])
            _resultcheck["TLSA"].append([_mx,_tlsa])

        _now = int(time.time())
        return f"<<<domaincheck:sep(0):cached({_now},{self.interval*2})>>>\n" + json.dumps(_resultcheck) + "\n<<<>>>"

    def _blocklist(self):
        _ipaddr = [_ip.strip() for _ip in self.config.get("ipaddress","").split(",") if _ip.strip()]
        _dns = checkmk_resolver()
        _service = self.config.get("service","")
        if not _ipaddr:
            _hostname = self.config.get("hostname")
            _ipaddr = list(map(str,_dns.resolve(_hostname,"A")[1]))
            if not _service:
                _service = _hostname
        if not _service and _ipaddr:
            _service = _ipaddr[0]
        _listed = []
        _ipchecklist = set(filter(lambda x: len(x) > 0,_ipaddr))
        if len(_ipchecklist) == 0:
            return ""
        for _ip in _ipchecklist:
            _reverse_ip = _dns.dns_reverseip(str(_ip))
            for _blacklist in BLACKLISTS:
                if _dns.resolve(f"{_reverse_ip}.{_blacklist}")[1]:
                    _listed.append((_ip,_blacklist))

        _total_listed = len(_listed)
        _status = 2 if _total_listed > 0 else 0
        _message = " ".join(_ipaddr) + " not blocked"
        if _total_listed > 0:
            _message = ",".join([f"{_ip} is on {_bl}" for _ip,_bl in _listed])
        _legacy = "{0} \"Blocklist {1}\" blocklist={2}|blocked={3} {4}".format(_status,_service,len(BLACKLISTS),_total_listed,_message)
        _now = int(time.time())
        return f"<<<local:sep(0)>>>\ncached({_now},{self.interval*2}) " + _legacy + "\n<<<>>>"

    def __str__(self):
        with self._mutex:
            sys.stderr.write(f"getdata-{self.id}\n")
            sys.stderr.flush()
            return self._data
        
    def __repr__(self):
            _next = self.nextrun - time.time()
            return f"{self.id}: {_next}"

    def __lt__(self,other):
        return self.nextrun < other.nextrun

    def cachecontent(self,content):
        _now = int(time.time())
        _cache=f"cache({_now},{self.interval})"
        for _section in re.findall(r"^<<<(.*?)>>>\s*$",content,re.M):
            if _section.group(1).startswith("local"):
                continue

    @staticmethod
    def smtpconnect(hostname,ipaddr=None,port=25,starttls=True):
        _banner = ""
        if ipaddr == None:
            ipaddr = hostname
        try:
            _sock = socket.create_connection((str(ipaddr),port),timeout=5)
            _sock.settimeout(20)
            _banner = _sock.recv(2048)
            while not _banner.startswith(b"220 "):
                _banner = _sock.recv(2048)
            _banner = _banner.decode("utf-8")
            _sock.send(b"EHLO checkmkopnSenseAgent\r\n")
            if starttls:
                if _sock.recv(4096).find(b"250-STARTTLS") == -1:
                    _sock.close()
                    return None,_banner.strip("\r\n")
                _sock.send(b"STARTTLS\r\n")
                _sock.recv(1024)
                _ctx = SSL.Context(SSL.SSLv23_METHOD)
                _ssl = SSL.Connection(_ctx,_sock)
                _ssl.set_connect_state()
                _ssl.set_tlsext_host_name(hostname.encode("ascii"))
                _ssl.setblocking(1)
                try:
                    _ssl.do_handshake()
                except SSL.WantReadError:
                    pass
                _ssl.sock_shutdown(socket.SHUT_RDWR)
                _sock.close()
                _sock = _ssl
            else:
                _sock.recv(1024)
        except socket.error:
            return None,""
        return _sock,_banner.strip("\r\n")

    def getcertinfo(self,x509cert,tlsa=None,usage=0):
        if x509cert == None:
            return {}
        elif type(x509cert) == list:
            return [self.getcertinfo(x,tlsa,usage) for x in x509cert]
        else:
            try:
                _tlsa = []
                if tlsa:
                    for _entry in filter(lambda x: x[0] == usage,tlsa):
                        _certhash, _tlsa_rr = self.get_tlsa_record(x509cert,usage,selector=_entry[1],mtype=_entry[2])
                        _tlsa.append([_entry[3] == _certhash,_tlsa_rr])
                _dns_altnames = []
                for _count in range(x509cert.get_extension_count()):
                    _extension = x509cert.get_extension(_count)
                    if _extension.get_short_name() == b"subjectAltName":
                        for _san in str(_extension).split(", "):
                            if _san.startswith("DNS:"):
                                _dns_altnames.append(_san[4:])

                return {
                    "cn"        : x509cert.get_subject().commonName,
                    "notAfter"  : x509cert.get_notAfter().decode("ascii"),
                    "notBefore" : x509cert.get_notBefore().decode("ascii"),
                    "keysize"   : x509cert.get_pubkey().bits(),
                    "algo"      : x509cert.get_signature_algorithm().decode("ascii"),
                    "san"       : _dns_altnames,
                    "tlsa"      : _tlsa
                }
            except:
                return {}

    @staticmethod
    def get_tlsa_record(x509cert,usage,selector,mtype):
        if selector == 0:
            _cert = crypto.dump_certificate(crypto.FILETYPE_ASN1,x509cert)
        else:
            _cert = crypto.dump_publickey(crypto.FILETYPE_ASN1,x509cert.get_pubkey())
        if mtype == 0:
            _hash = _cert.hex()
        elif mtype == 1:
            _hash = hashlib.sha256(_cert).hexdigest()
        elif mtype == 2:
            _hash = hashlib.sha512(_cert).hexdigest()
        else:
            _hash = _cert.hex() ## todo unknown
        return _hash,f"{usage} {selector} {mtype} {_hash}"


class checkmk_taskrunner(object):
    def __init__(self,cmkserver):
        self._mutex = threading.RLock()
        self.isrunning = True
        self._queue = []
        self.err = None
        self._event = threading.Event()        

    def start(self):
        _t = threading.Thread(target=self._run_forever,name="cmk_taskrunner")
        _t.daemon = True
        _t.start()
        
    def get_data(self,tenant=None):
        _data = []
        _fails = 0
        _task_running_count = len(self._get_running_task_threads())
        with self._mutex:
            sys.stderr.flush()
            if self.err:
                for _line in str(self.err).split():
                    sys.stderr.write(_line)
                    self.err = None
            _task_count = len(self._queue)
            if _task_count == 0:
                return []
            _piggyback = ""
            _data = []
            for _task in sorted(self._queue,key=lambda x: x.get_piggyback):
                if _task.error:
                    _fails += 1
                #if tenant in (None,_task.tenant):
                if len(_task.tenant) == 0 or tenant in _task.tenant:
                    if _task.get_piggyback != _piggyback:
                        if _piggyback != "":
                            _data += ["<<<<>>>>"]
                        _piggyback = _task.get_piggyback
                        if _piggyback:
                            _data += [f"<<<<{_piggyback}>>>>"]
                    _out = str(_task)
                    if len(_out.strip()) > 0:
                        _data += _out.split("\n")
            if _piggyback != "":
                _data += ["<<<<>>>>"]

        ## own section header: the line before can be any section (spool files, plugins)
        _task_service = "{0} \"CMK Tasks\" tasks={1}|tasks_running={2}|tasks_failed={3} {4}".format(0 if _fails == 0 else 1,_task_count,_task_running_count,_fails,"OK" if _fails == 0 else f"{_fails} failed")
        return ["<<<local:sep(0)>>>",_task_service] + _data

    def check_taskdir(self):
        _ids = []
        for _file in glob.glob(f"{TASKDIR}/*.task"):
            _id = os.path.basename(_file)
            _task = list(filter(lambda x: x.id == _id,self._queue))
            if _task:
                if _task[0].lastmodified < os.stat(_file).st_mtime:
                    sys.stderr.write(f"{_id} not modified\n")
                    sys.stderr.flush()
                    _ids.append(_id)
                    continue
            with open(_file,"r",encoding="utf-8") as _f:
                _options = dict(TASKFILE_REGEX.findall(_f.read()))
            _type = _options.get("type","").strip()
            if _type not in ("nmap","speedtest","proxy","ssh","domain","blocklist","cmk","dummy"):
                sys.stderr.write(f"unknown {_type}\n")
                sys.stderr.flush()
                continue
            #pprint(_options)
            if _task:
                _task[0].update(_options)
            else:
                _task = checkmk_task(_id,_options)
                self._queue.append(_task)
            _ids.append(_id)

        # remove old tasks
        for _task in self._queue:
            if _task.id not in _ids:
                self._queue.remove(_task)
        #self._queue = list(filter(lambda x: x.id in _ids,self._queue)) ## remove config if file removed or disabled 
        #pprint(self._queue)

    def _get_running_task_threads(self):
        return list(filter(lambda x: x.name.endswith(".task"),threading.enumerate()))

    def _run_forever(self):
        _check = 0
        PREEXEC = 120
        while self.isrunning:
            try:
                _now = time.time()
                if _check + 600 < _now:
                    with self._mutex:
                        self.check_taskdir()
                    _check = _now
                    continue

                next_task = None
                with self._mutex:
                    if self._queue:
                        self._queue.sort()
                        next_task = self._queue[0]

                if next_task:
                    sys.stderr.write(f"next: {next_task.id} {next_task!r}\n")
                    sys.stderr.flush()
                    wait_time = max(0, next_task.nextrun - _now - PREEXEC)
                    if wait_time > 0:
                        self._event.wait(min(30, wait_time))
                        self._event.clear()
                    else:
                        self._run_task(next_task)
                else:
                    self._event.wait(30)
                    self._event.clear()

            except Exception as err:
                sys.stderr.write(str(err) + "\n")
                sys.stderr.flush()

    def _run_task(self, task):
        running_tasks = self._get_running_task_threads()
        if len(running_tasks) < MAX_SIMULATAN_THREADS:
            task.run()
        else:
            sys.stderr.write("Max Threads running wait\n")
            sys.stderr.flush()
            self._event.wait(3)
            self._event.clear()


REGEX_SMART_VENDOR = re.compile(r"^\s*(?P<num>\d+)\s(?P<name>[-\w]+).*\s{2,}(?P<value>[\w\/.+() ]+)$",re.M)
REGEX_SMART_DICT = re.compile(r"^(.*?)[:=]\s*(.*?)$",re.M)
class smart_disc(object):
    def __init__(self,device,description=""):
        self.device = device
        if description:
            self.description = description
        MAPPING = {
            "Model Family"      : ("model_family"       ,lambda x: x),
            "Model Number"      : ("model_family"       ,lambda x: x),
            "Product"           : ("model_family"       ,lambda x: x),
            "Vendor"            : ("vendor"             ,lambda x: x),
            "Revision"          : ("revision"           ,lambda x: x),
            "Device Model"      : ("model_type"         ,lambda x: x),
            "Serial Number"     : ("serial_number"      ,lambda x: x),
            "Serial number"     : ("serial_number"      ,lambda x: x),
            "Firmware Version"  : ("firmware_version"   ,lambda x: x),
            "User Capacity"     : ("capacity"           ,lambda x: x.split(" ")[0].replace(",","")),
            "Total NVM Capacity": ("capacity"           ,lambda x: x.split(" ")[0].replace(",","")),
            "Rotation Rate"     : ("rpm"                ,lambda x: x.replace(" rpm","")),
            "Form Factor"       : ("formfactor"         ,lambda x: x),
            "SATA Version is"   : ("transport"          ,lambda x: x.split(",")[0]),
            "Transport protocol": ("transport"          ,lambda x: x),
            "SMART support is"  : ("smart"              ,lambda x: int(x.lower() == "enabled")),
            "Critical Warning"  : ("critical"           ,lambda x: self._saveint(x,base=16)),
            "Temperature"       : ("temperature"        ,lambda x: x.split(" ")[0]),
            "Data Units Read"   : ("data_read_bytes"    ,lambda x: x.split(" ")[0].replace(",","")),
            "Data Units Written": ("data_write_bytes"   ,lambda x: x.split(" ")[0].replace(",","")),
            "Power On Hours"    : ("poweronhours"       ,lambda x: x.replace(",","")),
            "Power on minutes since format" : ("poweronhours" ,lambda x: self._saveint(x)/60),
            "Accumulated power on time, hours:minutes" : ("poweronhours" ,lambda x: x.split(":")[0]),
            "Power_On_Hours_and_Msec" : ("poweronhours" ,lambda x: x.split("h")[0]),
            "Power Cycles"      : ("powercycles"        ,lambda x: x.replace(",","")),
            "NVMe Version"      : ("transport"          ,lambda x: f"NVMe {x}"),
            "Raw_Read_Error_Rate"   : ("error_rate"     ,lambda x: x.split(" ")[-1].replace(",","")),
            "Reallocated_Sector_Ct" : ("reallocate"     ,lambda x: x.replace(",","")),
            "Seek_Error_Rate"       : ("seek_error_rate",lambda x: x.split(" ")[-1].replace(",","")),
            "Power_Cycle_Count"     : ("powercycles"        ,lambda x: x.replace(",","")),
            "Temperature_Celsius"   : ("temperature"        ,lambda x: x.split(" ")[0]),
            "Temperature_Internal"  : ("temperature"        ,lambda x: x.split(" ")[0]),
            "Drive_Temperature"     : ("temperature"        ,lambda x: x.split(" ")[0]),
            "UDMA_CRC_Error_Count"  : ("udma_error"         ,lambda x: x.replace(",","")),
            "Offline_Uncorrectable" : ("uncorrectable"      ,lambda x: x.replace(",","")),
            "Power_On_Hours"        : ("poweronhours"       ,lambda x: x.replace(",","")),
            "Spin_Retry_Count"      : ("spinretry"          ,lambda x: x.replace(",","")),
            "Current_Pending_Sector": ("pendingsector"      ,lambda x: x.replace(",","")),
            "Current Drive Temperature"         : ("temperature"        ,lambda x: x.split(" ")[0]),
            "Reallocated_Event_Count"           : ("reallocate_ev"      ,lambda x: x.split(" ")[0]),
            "Warning  Comp. Temp. Threshold"    : ("temperature_warn"   ,lambda x: x.split(" ")[0]),
            "Critical Comp. Temp. Threshold"    : ("temperature_crit"   ,lambda x: x.split(" ")[0]),
            "Media and Data Integrity Errors"   : ("media_errors"       ,lambda x: x),
            "Airflow_Temperature_Cel"           : ("temperature"        ,lambda x: x),
            "number of hours powered up"        : ("poweronhours" ,lambda x: x.split(".")[0]),
            "Accumulated power on time, hours" : ("poweronhours" ,lambda x: x.split(":")[0].replace("minutes ","")),
            "Accumulated start-stop cycles"     : ("powercycles"        ,lambda x: x),
            "Available Spare"                   : ("wearoutspare"       ,lambda x: x.replace("%","")),
            "SMART overall-health self-assessment test result" : ("smart_status" ,lambda x: int(x.lower().strip() == "passed")),
            "SMART Health Status"   : ("smart_status" ,lambda x: int(x.lower() == "ok")),
        }
        self._get_data()
        for _key, _value in REGEX_SMART_DICT.findall(self._smartctl_output):
            if _key in MAPPING.keys():
                _map = MAPPING[_key]
                setattr(self,_map[0],_map[1](_value))

        for _vendor_num,_vendor_text,_value in REGEX_SMART_VENDOR.findall(self._smartctl_output):
            if _vendor_text in MAPPING.keys():
                _map = MAPPING[_vendor_text]
                setattr(self,_map[0],_map[1](_value))

    def _saveint(self,val,base=10):
        try:
            return int(val,base)
        except (TypeError,ValueError):
            return 0

    def _get_data(self):
        try:
            self._smartctl_output = subprocess.check_output(["smartctl","-a","-n","standby", f"/dev/{self.device}"],encoding=sys.stdout.encoding,timeout=10)
        except subprocess.CalledProcessError as e:
            if e.returncode & 0x1:
                raise
            _status = ""
            self._smartctl_output = e.output
            if e.returncode & 0x2:
                _status = "SMART Health Status:  CRC Error"
            if e.returncode & 0x4:
                _status = "SMART Health Status:  PREFAIL"
            if e.returncode & 0x3:
                _status = "SMART Health Status:  DISK FAILING"
                
            self._smartctl_output += f"\n{_status}\n"
        except subprocess.TimeoutExpired:
            self._smartctl_output += "\nSMART smartctl Timeout\n"

    def __str__(self):
        _ret = []
        if getattr(self,"transport","").lower() == "iscsi": ## ignore ISCSI
            return ""
        if not getattr(self,"model_type",None):
            self.model_type = getattr(self,"model_family","unknown")
        if not getattr(self,"model_family",None):
            self.model_type = getattr(self,"model_type","unknown")
        for _k,_v in self.__dict__.items():
            if _k.startswith("_") or _k in ("device"): 
                continue
            _ret.append(f"{self.device}|{_k}|{_v}")
        return "\n".join(_ret)

CRON_ACTION_FILE = "/usr/local/opnsense/service/conf/actions.d/actions_checkmkagent.conf"
CRON_COMMAND = "checkmkagent update" ## configd action: file actions_checkmkagent.conf, section [update]
CRON_PHP = r"""<?php
require_once("script/load_phalcon.php");
$mdl = new \OPNsense\Cron\Cron();
foreach ($mdl->jobs->job->iterateItems() as $uuid => $job) {
    if ((string)$job->command == $argv[1]) {
        $mdl->jobs->job->del($uuid);
    }
}
if ($argv[2] == "add") {
    $job = $mdl->jobs->job->Add();
    $job->setNodes(["enabled" => "1", "minutes" => $argv[3], "hours" => $argv[4], "days" => $argv[5],
        "months" => $argv[6], "weekdays" => $argv[7], "who" => "root", "command" => $argv[1],
        "parameters" => $argv[8], "description" => "Checkmk agent update (" . $argv[8] . ")"]);
    $messages = $mdl->performValidation();
    if ($messages->count() > 0) {
        foreach ($messages as $message) {
            echo $message->getField() . ": " . $message->getMessage() . "\n";
        }
        exit(1);
    }
}
$mdl->serializeToConfig();
\OPNsense\Core\Config::getInstance()->save();
echo "ok\n";
"""

def _run_php(*args):
    _proc = subprocess.run(["php","--"] + list(args),input=CRON_PHP,capture_output=True,text=True,timeout=120)
    return _proc.returncode, (_proc.stdout + _proc.stderr).strip()

def _system(*cmd):
    subprocess.run(list(cmd),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120)

def install_update_cron(schedule,branch):
    ## configd action (shown in System > Settings > Cron) and a cron job for --update --yes
    with open(CRON_ACTION_FILE,"w") as _f:
        _f.write("# checkmk-opnsense-agent --install-cron, removed by --uninstall-cron\n"
                 "[update]\n"
                 f"command:{SCRIPTPATH} --yes --update\n"
                 "parameters:%s\n"
                 "type:script\n"
                 "message:Checkmk agent update %s\n"
                 "description:Checkmk agent update\n")
    _system("service","configd","restart")
    _rc, _out = _run_php(CRON_COMMAND,"add",*schedule,branch)
    if _rc != 0:
        sys.exit(f"cron job not added: {_out}")
    _system("configctl","cron","restart")
    log(f"cron job added: {' '.join(schedule)} update to {branch}")
    print(f"cron job added (System > Settings > Cron): {' '.join(schedule)}, {SCRIPTPATH} --yes --update {branch}")

def uninstall_update_cron():
    _rc, _out = _run_php(CRON_COMMAND,"remove")
    if _rc != 0:
        sys.exit(f"cron job not removed: {_out}")
    _system("configctl","cron","restart")
    if os.path.exists(CRON_ACTION_FILE):
        os.remove(CRON_ACTION_FILE)
        _system("service","configd","restart")
    log("cron job removed")
    print("cron job and configd action removed")

SYSHOOK_START_DIR = "/usr/local/etc/rc.syshook.d/start"
AGENT_PATH = os.path.join(SYSHOOK_START_DIR,"99-checkmk_agent") ## installed name (README, handbook), the cron job calls it

def is_installed_agent(path=None):
    return os.path.realpath(path or SCRIPTPATH) == os.path.realpath(AGENT_PATH)

def find_old_agents(own=None,directory=SYSHOOK_START_DIR):
    ## other copies of this agent in the boot directory, e.g. 99-checkmk-agent from an old manual install: at boot the
    ## first one in alphabetical order starts and holds port 6556, the automatic update only renews its own file
    _own = os.path.realpath(own or SCRIPTPATH)
    _ret = []
    for _path in sorted(glob.glob(os.path.join(directory,"*"))):
        if not os.path.isfile(_path) or os.path.realpath(_path) == _own:
            continue
        try:
            with open(_path,"rb") as _f:
                _head = _f.read(8192).decode("utf-8","replace")
        except OSError:
            continue
        ## every version since 0.6 has the version and "rc.syshook.d/start/99-checkmk_agent" in its first lines
        _version = re.search(r'^__VERSION__\s*=\s*"([0-9.]+)"',_head,re.M)
        if _version and "checkmk_agent" in _head:
            _ret.append((_path,_version.group(1)))
    return _ret

def _agent_pids(path):
    ## processes running the file: "python3 /usr/local/etc/rc.syshook.d/start/99-checkmk-agent [--start]"
    ## two -o: on FreeBSD "-o pid=,command=" is the column pid with the header ",command="
    _out = subprocess.run(["ps","-axww","-o","pid=","-o","command="],capture_output=True,text=True,timeout=30).stdout
    _pids = []
    for _line in _out.splitlines():
        _fields = _line.split()
        if len(_fields) >= 3 and path in _fields[1:4] and int(_fields[0]) != os.getpid():
            _pids.append(int(_fields[0]))
    return _pids

def remove_old_agents(own=None,directory=SYSHOOK_START_DIR):
    ## stop and delete other agent copies (see find_old_agents); returns [(path, version, stopped pids)]
    _removed = []
    for _path,_version in find_old_agents(own,directory):
        _pids = _agent_pids(_path)
        for _pid in _pids:
            try:
                os.kill(_pid,signal.SIGTERM)
            except ProcessLookupError:
                pass
        for _ in range(50):
            if not any(check_pid(_pid) for _pid in _pids):
                break
            time.sleep(0.1)
        for _pid in _pids:
            if check_pid(_pid):
                try:
                    os.kill(_pid,signal.SIGKILL)
                except ProcessLookupError:
                    pass
        try:
            os.remove(_path)
        except OSError as e:
            log(f"old agent {_path} ({_version}) not removed: {e}","err")
            continue
        _message = f"removed old agent {_path} ({_version})" + (f", stopped pid {','.join(map(str,_pids))}" if _pids else "")
        log(_message)
        print(_message,flush=True) ## before the fork of the daemon, or every fork prints it again
        _removed.append((_path,_version,_pids))
    return _removed

if __name__ == "__main__":
    import argparse
    class SmartFormatter(argparse.HelpFormatter):
        def _split_lines(self, text, width):
            if text.startswith('R|'):
                return text[2:].splitlines()  
            # this is the RawTextHelpFormatter._split_lines
            return argparse.HelpFormatter._split_lines(self, text, width)
    _checks_available = sorted(list(map(lambda x: x.split("_")[1],filter(lambda x: x.startswith("check_") or x.startswith("checklocal_"),dir(checkmk_checker)))))
    _ = lambda x: x
    _parser = argparse.ArgumentParser(
        add_help=False,
        formatter_class=SmartFormatter
    )
    _parser.add_argument("-h","--help",action="store_true",
        help=_("show help message"))
    _parser.add_argument("--start",action="store_true",
        help=_("start the daemon"))
    _parser.add_argument("--restart",action="store_true",
        help=_("stop and restart the daemon"))
    _parser.add_argument("--stop",action="store_true",
        help=_("stop the daemon"))
    _parser.add_argument("--status",action="store_true",
        help=_("show daemon status"))
    _parser.add_argument("--nodaemon",action="store_true",
        help=_("run in foreground"))
    _parser.add_argument("--checkoutput",nargs="?",const="127.0.0.1",type=str,metavar="hostname",
        help=_("connect to [hostname]port and decrypt if needed"))
    _parser.add_argument("--update",nargs="?",const="main",type=str,metavar="branch/commitid",
        help=_("update the agent: release (main) or testing, e.g. --update testing"))
    _parser.add_argument("--yes",action="store_true",
        help=_("with --update: no questions, no downgrade, restart the running agent (for cron)"))
    _parser.add_argument("--install-cron",nargs="?",const="0 3 * * *",type=str,dest="install_cron",metavar="schedule",
        help=_("add a cron job (System > Settings > Cron) for --update --yes, default \"0 3 * * *\" (03:00 daily)"))
    _parser.add_argument("--cron-branch",type=str,dest="cron_branch",default="main",choices=("main","testing"),
        help=_("with --install-cron: update to the release (main, default) or testing"))
    _parser.add_argument("--uninstall-cron",action="store_true",dest="uninstall_cron",
        help=_("remove the cron job and the configd action of --install-cron"))
    _parser.add_argument("--config",type=str,dest="configfile",default=CHECKMK_CONFIG,
        help=_("path to config file"))
    _parser.add_argument("--port",type=int,default=6556,
        help=_("port checkmk_agent listen"))
    _parser.add_argument("--encrypt",type=str,dest="encrypt",
        help=_("encryption password (do not use from cmdline)"))
    _parser.add_argument("--pidfile",type=str,default="/var/run/checkmk_agent.pid",
        help=_("path to pid file"))
    _parser.add_argument("--onlyfrom",type=str,
        help=_("comma seperated ip addresses to allow"))
    _parser.add_argument("--expire_inventory",type=int,default=3600*4,
        help=_("number of seconds for inventory expire (default 4h)"))
    _parser.add_argument("--skipcheck",type=str,
        help=_("R|comma seperated checks that will be skipped \n{0}".format("\n".join([", ".join(_checks_available[i:i+10]) for i in range(0,len(_checks_available),10)]))))
    _parser.add_argument("--skipservice",type=str,
        help=_("comma seperated OPNsense services (name or description) that may be stopped without CRIT in 'Services'"))
    _parser.add_argument("--skipcert",type=str,
        help=_("comma seperated certificates (description, common name or refid) without service 'Certificate'"))
    _parser.add_argument("--netbird_idle",type=str,choices=("ok","warn","crit"),
        help=_("state of an idle (offline) NetBird peer, default ok"))
    _parser.add_argument("--zabbix",action="store_true",
        help=_("only output local checks as json for zabbix parsing"))
    _parser.add_argument("--debug",action="store_true",
        help=_("debug output"))
    _parser.add_argument("--configdebug",action="store_true",
        help=_("show json config for debugging"))

    def _args_error(message):
        print("#"*35)
        print("checkmk_agent for opnsense")
        print(f"Version: {__VERSION__}")
        print("#"*35)
        print(message)
        print("")
        print("use --help or -h for help")
        sys.exit(1)
    _parser.error = _args_error
    args = _parser.parse_args()
    args.cli_options = {_key: getattr(args,_key,None) for _key in RELOADABLE_OPTIONS}
    if args.configfile and os.path.exists(args.configfile):
        for _k,_v in read_config(args.configfile).items():
            if _k == "port":
                args.port = int(_v)
            if _k == "encrypt" and args.encrypt == None:
                args.encrypt = _v
            if _k == "onlyfrom":
                args.onlyfrom = _v
            if _k == "expire_inventory":
                args.expire_inventory = _v
            if _k == "skipcheck":
                args.skipcheck = _v
            if _k == "skipservice":
                args.skipservice = _v
            if _k == "skipcert":
                args.skipcert = _v
            if _k == "netbird_idle":
                args.netbird_idle = _v
            if _k == "tenants":
                args.tenants = _v
            if _k.lower() == "localdir":
                LOCALDIR = _v
            if _k.lower() == "plugindir":
                PLUGINSDIR = _v
            if _k.lower() == "spooldir":
                SPOOLDIR = _v

    _server = checkmk_server(**args.__dict__)
    _pid = 0
    try:
        with open(args.pidfile,"rt") as _pidfile:
            _pid = int(_pidfile.read())
    except (FileNotFoundError,IOError,ValueError):
        _out = subprocess.check_output(["sockstat", "-l", "-p", str(args.port),"-P", "tcp"],encoding=sys.stdout.encoding)
        try:
            _pid = int(re.findall(r"\s(\d+)\s",_out.split("\n")[1])[0])
        except (IndexError,ValueError):
            pass
    _active_methods = [getattr(args,x,False) for x in ("start","stop","restart","status","zabbix","nodaemon","debug","configdebug","update","checkoutput","help","uninstall_cron")] + [args.install_cron is not None]
    if SYSHOOK_METHOD and not any(_active_methods):
        #print(f"SYSHOOK {SYSHOOK_METHOD} - {repr(_active_methods)}")
        log(f"using syshook {SYSHOOK_METHOD[0]}")
        setattr(args,SYSHOOK_METHOD[0],True)
    if is_installed_agent() and (args.start or args.restart or args.update):
        ## only 99-checkmk_agent cleans up: a copy under another name (or in /tmp for tests) never deletes anything
        _stopped = [_p for _,_,_pids in remove_old_agents() for _p in _pids]
        if _pid in _stopped:
            _pid = 0
        if _stopped and args.update: ## the old agent served port 6556: start this one, the update restarts it if needed
            os.system(f"{SCRIPTPATH} --start")
            time.sleep(3)
            try:
                with open(args.pidfile,"rt") as _pidfile:
                    _pid = int(_pidfile.read())
            except (OSError,ValueError):
                _pid = 0
    if args.start:
        if _pid > 0:
            try:
                os.kill(_pid,0)
                sys.stderr.write(f"allready running with pid {_pid}\n")
                sys.stderr.flush()
                sys.exit(1)
            except OSError:
                pass
        _server.daemonize()

    elif args.status:
        if _pid <= 0:
            print("not running")
        else:
            try:
                os.kill(_pid,0)
                print("running")
            except OSError:
                print("not running")

    elif args.stop or args.restart:
        if _pid == 0:
            sys.stderr.write("not running\n")
            sys.stderr.flush()
            if args.stop:
                sys.exit(1)
        else: ## never os.kill(0): that is the whole process group, e.g. the ssh session
            try:
                print("stopping",flush=True)
                os.kill(_pid,signal.SIGTERM)
            except ProcessLookupError:
                if os.path.exists(args.pidfile):
                    os.remove(args.pidfile)

        if args.restart:
            print("starting",flush=True)
            time.sleep(3)
            _server.daemonize()

    elif args.checkoutput:
        sys.stdout.write(_server.cmkclient(**args.__dict__))
        sys.stdout.write("\n")
        sys.stdout.flush()

    elif args.debug:
        sys.stdout.write(_server.do_checks(debug=True).decode(sys.stdout.encoding))
        sys.stdout.flush()

    elif args.configdebug:
        sys.stdout.write(json.dumps(_server._config_reader()))
        sys.stdout.write("\n")
        sys.stdout.flush()

    elif args.zabbix:
        sys.stdout.write(_server.do_zabbix_output())
        sys.stdout.flush()

    elif args.nodaemon:
        _server.server_start()

    elif args.install_cron is not None:
        _schedule = args.install_cron.split()
        if len(_schedule) != 5:
            sys.exit(f"cron schedule needs 5 fields (minute hour day month weekday), e.g. \"0 3 * * *\": {args.install_cron}")
        install_update_cron(_schedule,args.cron_branch)

    elif args.uninstall_cron:
        uninstall_update_cron()

    elif args.update:
        import hashlib
        import difflib
        from packaging.version import Version
        def _update_log(message,prio="notice"):
            log(f"update: {message}",prio)
            print(message)
        try:
            _github_req = requests.get(UPDATE_API_URL.format(ref=args.update),headers=UPDATE_HEADERS,timeout=30)
        except requests.RequestException as e:
            _update_log(f"{UPDATE_REPO_URL} not reachable: {e}","warning")
            sys.exit(1)
        if _github_req.status_code != 200:
            _update_log(f"Error {_github_req.status_code} from {UPDATE_REPO_URL} ({args.update})","warning")
            sys.exit(1)
        _github_version = _github_req.json()
        try:
            _github_last_modified = datetime.strptime(_github_req.headers.get("last-modified"),"%a, %d %b %Y %X %Z")
        except (TypeError,ValueError):
            _github_last_modified = datetime.now()
        _new_script = base64.b64decode(_github_version.get("content")).decode("utf-8")
        _new_version = re.findall(r"^__VERSION__.*?\"([0-9.]*)\"",_new_script,re.M)
        _new_version = _new_version[0] if _new_version else "0.0.0"
        _script_location = os.path.realpath(__file__)
        _current_last_modified = datetime.fromtimestamp(int(os.path.getmtime(_script_location)))
        with (open(_script_location,"rb")) as _f:
            _content = _f.read()
        _current_sha = hashlib.sha1(f"blob {len(_content)}\0".encode("utf-8") + _content).hexdigest()
        _content = _content.decode("utf-8")
        if _current_sha == _github_version.get("sha"):
            if args.yes:
                log(f"update: {__VERSION__} is up to date ({args.update})")
            print(f"allready up to date {_current_sha}")
            sys.exit(0)
        _version = Version(__VERSION__)
        _nversion = Version(_new_version)
        if _version == _nversion:
            print("same Version but checksums mismatch")
            if args.yes: ## unattended: only a newer version (a testing build and the release can share the number)
                _update_log(f"{__VERSION__} is installed, {args.update} has the same version, nothing to do")
                sys.exit(0)
        elif _version > _nversion:
            print(f"ATTENTION: Downgrade from {__VERSION__} to {_new_version}")
            if args.yes: ## unattended (cron): never downgrade, e.g. testing installed and the job updates the release
                _update_log(f"{__VERSION__} is newer than {_new_version} ({args.update}), no downgrade")
                sys.exit(0)
        try: ## never install a file that does not even compile
            compile(_new_script,_script_location,"exec")
        except SyntaxError as e:
            _update_log(f"{_new_version} from {args.update} does not compile, not installed: {e}","err")
            sys.exit(1)

        def _install():
            _tmp = f"{_script_location}.new"
            with open(_tmp,"wb") as _f:
                _f.write(_new_script.encode("utf-8"))
            os.chmod(_tmp,os.stat(_script_location).st_mode)
            os.replace(_tmp,_script_location)
            _update_log(f"updated from {__VERSION__} to {_new_version} ({args.update})")

        def _restart():
            print("stopping Daemon")
            os.kill(_pid,signal.SIGTERM)
            print("waiting")
            time.sleep(5)
            print("restart")
            os.system(f"{_script_location} --start")

        def _running():
            try:
                os.kill(_pid,0)
                return _pid > 0
            except OSError:
                return False

        if args.yes:
            _install()
            if _running():
                _restart()
            sys.exit(0)
        while True:
            try:
                _answer = input(f"Update {_script_location} to {_new_version} (y/n) or show difference (d)? ")
            except KeyboardInterrupt:
                print("")
                sys.exit(0)
            if _answer in ("Y","y","yes","j","J"):
                _install()
                if _running():
                    try:
                        _answer = input(f"Daemon is running (pid:{_pid}), reload and restart (Y/N)? ")
                    except KeyboardInterrupt:
                        print("")
                        sys.exit(0)
                    if _answer in ("Y","y","yes","j","J"):
                        _restart()
                        sys.exit(0)
                break
            elif _answer in ("D","d"):
                for _line in difflib.unified_diff(_content.split("\n"),
                            _new_script.split("\n"),
                            fromfile=f"Version: {__VERSION__}",
                            fromfiledate=_current_last_modified.isoformat(),
                            tofile=f"Version: {_new_version}",
                            tofiledate=_github_last_modified.isoformat(),
                            n=1,
                            lineterm=""):
                    print(_line)
            else:
                break

    elif args.help:
        print("#"*35)
        print("checkmk_agent for opnsense")
        print(f"Version: {__VERSION__}")
        print("#"*35)
        print("")
        print(f"Latest Version under {UPDATE_REPO_URL} (release: --update, testing: --update testing)")
        print(f"Bug reports and feature requests: {UPDATE_REPO_URL}/issues")
        print("Questions under https://forum.opnsense.org/index.php?topic=26594.0\n")
        print("Server-side implementation for")
        print("-"*35)
        print("\t* smart - plugin os-smart (smartctl) and the Checkmk agent plugin smart_posix in /usr/local/check_mk_agent/plugins/")
        print("\t          (with skipcheck: smartinfo), or for the section disk_smart_info the mkp from https://github.com/bashclub/checkmk-smart")
        print("\t* squid - install the mkp from https://exchange.checkmk.com/p/squid and forwarder -> listen on loopback active\n")
        _parser.print_help()
        print("\n")
        if "start" in SYSHOOK_METHOD:
            print("The agent will start automatic on system boot")
        else:
            print("to start the agent on boot, copy the file to /usr/local/etc/rc.syshook.d/start/")
        print(f"The CHECKMK_BASEDIR is under {BASEDIR} (local,plugin,spool,tasks).")
        print(f"Default config file location is {args.configfile}, create it if it doesn't exist.")
        print("Config file options port,encrypt,onlyfrom,skipcheck,skipservice,skipcert,netbird_idle,tenants with a colon and the value like the commandline option\n")
        print("active config:")
        print("-"*35)
        for _opt in ("port","encrypt","onlyfrom","skipcheck","skipservice","skipcert","netbird_idle","tenants"):
            _val = getattr(args,_opt,None)
            if _val:
                print(f"{_opt}: {_val}")
        print("\n")
        print("the following tasks are found")
        try:
            _taskrunner = checkmk_taskrunner(None)
            _taskrunner.check_taskdir()
            for _task in sorted(_taskrunner._queue,key=lambda x: (x.type,x.id)):
                print(" * [{type}]{id} ({interval} sec) piggyback:{piggyback} tenant:{tenant}".format(**_task.__dict__))
        except:
            raise

        print("")

    else:
        log("no arguments")
        print("#"*35)
        print("checkmk_agent for opnsense")
        print(f"Version: {__VERSION__}")
        print("#"*35)
        print("use --help or -h for help")
