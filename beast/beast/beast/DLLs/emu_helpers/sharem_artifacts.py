import re

class Artifacts_regex:
	environmentName = re.compile(r'(?:[\w(). -]+|=[A-Za-z]:)=')
	def __init__(self):
		self.total_findPath = None
		self.find_totalFiles = None
		self.find_totalFilesBeginning = None
		self.total_commandLineArguments = None
		self.total_webTraffic = None
		self.total_Registry = None
		self.find_exe_dll = None

	def initializeRegex(self):
		self.Paths()
		self.Files()
		self.CommandLineArgs()
		self.Web()
		self.Registry()
		self.ExeDLL()

	def Paths(self):
		find_environment = r"(?:(?:\%[A-Za-z86]+\%)(?:(?:\\|\\\\)(?:[^<>\"\*\/\\\|\?\n])+)+)"
		find_environment_2 = r"(?:(?:\%[A-Za-z86]+\%)(?:(?:\/)(?:[^<>\"\*\/\\\|\?\n])+)+)"
		find_letterDrives = r"(?:(?:[A-Za-z]:)(?:(?:\\|\\\\)(?:[^<>\"\*\/\\\|\?\n])+)+)"
		find_letterDrives_2 = r"(?:(?:[A-Za-z]:)(?:(?:\/)(?:[^<>\"\*\/\\\|\?\n])+)+)"
		find_letterDrives2 = r"(?:(?:[A-Za-z]:)(?:(?:\\|\\\\)(?:[^<>\"\*\/\\\|\?\n])+)+(?:\.[a-zA-Z0-9]{2,4})(?=$|[\s'\",;)\]]))"
		find_letterDrives2_2 = r"(?:(?:[A-Za-z]:)(?:(?:\/)(?:[^<>\"\*\/\\\|\?\n])+)+(?:\.[a-zA-Z0-9]{2,4})(?=$|[\s'\",;)\]]))"
		find_relativePaths = r"(?:(?:\.\.)(?:(?:\\|\\\\)(?:[^<>\"\*\/\\\|\?\n]+))+)"
		find_relativePaths_2 = r"(?:(?:\.\.)(?:(?:\/)(?:[^<>\"\*\/\\\|\?\n]+))+)"
		find_networkShares = r"(?:(?:\\\\)(?:[^<>\"\*\/\\\|\?\n]+)(?:(?:\\|\\\\)(?:[^<>\"\*\/\\\|\?\n]+(?:\$|\:)?))+)"
		find_networkShares_2 = r"(?:(?:\\\\)(?:[^<>\"\*\/\\\|\?\n]+)(?:(?:\/)(?:[^<>\"\*\/\\\|\?\n]+(?:\$|\:)?))+)"
		self.total_findPaths = find_letterDrives2 +"|"+find_letterDrives2_2+"|"+find_letterDrives+"|"+find_letterDrives_2+"|"+find_relativePaths+"|"+find_relativePaths_2+"|"+find_networkShares+"|"+find_networkShares_2+"|"+find_environment+"|"+find_environment_2

	def pathTexts(self, value):
		if isinstance(value, (list, tuple)):
			for item in value:
				yield from self.pathTexts(item)
			return
		for text in self.decodedPathTexts(value):
			if '\x00' not in text and text[:5].upper() != 'PATH=':
				yield text
				continue
			for item in text.split('\x00'):
				if not item:
					continue
				if item[:5].upper() == 'PATH=':
					yield from re.findall(r'(?:[^;"]|"[^"]*")+', item[5:])
					continue
				assignment = self.environmentName.match(item)
				yield item[assignment.end():] if assignment else item

	def decodedPathTexts(self, value):
		import ast
		if isinstance(value, (bytes, bytearray)):
			data = bytes(value)
		else:
			text = str(value)
			if text.startswith('0x'):
				if text.endswith(')'):
					handlePath = re.fullmatch(r'0x[0-9a-fA-F]+ \(CreateFile[AW]: (.*)\)', text)
					if handlePath:
						yield handlePath.group(1)
						return
				if '->' not in text:
					yield text
					return
			elif not text.startswith(("b'", 'b"')):
				yield text
				return
			match = re.fullmatch(r"""(?:0x[0-9a-fA-F]+\s*->\s*)?(b(?:'.*'|".*"))(?: \[preview truncated\])?""", text)
			if match is None:
				# ReadFile logs use binaryToStr's groups of four bytes. Feed the
				# decoded bytes through the same artifact extraction as older reports.
				hexPreview = re.fullmatch(r'0x[0-9a-fA-F]+ -> ((?:[0-9a-f]{8} )*(?:[0-9a-f]{2}){1,4})(?: \[(?:preview truncated(?:, Possible PE)?|Possible PE)\])?', text)
				if hexPreview:
					yield from self.decodedPathTexts(bytes.fromhex(hexPreview.group(1)))
					return
				quoted = re.fullmatch(r"""0x[0-9a-fA-F]+\s*->\s*((?:'.*'|".*"))""", text)
				if quoted is not None:
					try:
						text = ast.literal_eval(quoted.group(1))
					except (ValueError, SyntaxError):
						pass
				yield text
				return
			try:
				data = ast.literal_eval(match.group(1))
			except (ValueError, SyntaxError):
				return
		if data[1:2] == b'\x00' and b'=\x00' in data:
			try:
				text = data.decode('utf-16-le')
			except UnicodeDecodeError:
				pass
			else:
				if '\x00' in text and self.environmentName.match(text):
					yield text
					return
		for run in re.finditer(rb'[ -~]{3,}', data):
			yield run.group().decode('ascii')
		for run in re.finditer(rb'(?:[ -~]\x00){3,}', data):
			yield run.group().decode('utf-16-le')

	def parameterMatches(self, parameter):
		paths, files, commands, executables = [], [], [], []
		for text in self.pathTexts(parameter):
			if '/' in text or '\\' in text:
				paths.extend(re.findall(self.total_findPaths, text, re.IGNORECASE))
			if '.' in text:
				files.extend(name.strip() for name in re.findall(self.find_totalFiles, text))
				files.extend(name.strip() for name in re.findall(self.find_totalFilesBeginning, text, re.IGNORECASE))
				executables.extend(self.executablePathsFromText(text))
			commands.extend(re.findall(self.total_commandLineArguments, text, re.IGNORECASE))
		raw = str(parameter)
		web = re.findall(self.total_webTraffic, raw, re.IGNORECASE) if '.' in raw or '://' in raw else ()
		registry = re.findall(self.total_Registry, raw, re.IGNORECASE) if '\\' in raw else ()
		return paths, files, commands, web, registry, executables

	def collectParameters(self, artifacts, parameters):
		from functools import lru_cache
		cached = lru_cache(maxsize=256)(self.parameterMatches)
		for parameter in parameters:
			if type(parameter) is str and len(parameter) <= 1024:
				matches = cached(parameter)
			else:
				matches = self.parameterMatches(parameter)
			paths, files, commands, web, registry, executables = matches
			artifacts.path_artifacts.extend(paths)
			artifacts.file_artifacts.extend(files)
			artifacts.commandLine_artifacts.extend(commands)
			artifacts.web_artifacts.extend(web)
			artifacts.registry_artifacts.extend(registry)
			artifacts.exe_dll_artifacts.extend(executables)

	def Files(self):
		find_files = r"(?:[^<>:\"\*\/\\\|\?\n]+)(?:\.[A-Za-z1743]{2,5})"
		# gives a couple false positives, but this can be improved upon slowly
		## works best when paired with other regex.
		find_zip = r"(?:[^<>:\"\*\/\\\|\?\n]+\.)(?:7z|zip|rar|tar|tar\.gz|gzip|bzip2|wim|xz)(?:\b)"
		find_genericFiles = r"(?:[^<>:\"\*\/\\\|\?\n]+\.)(?:bin|log|exe|dll|txt|ini|ico|lnk|tmp|bak|cfg|config|msi|dat|rtf|cer|sys|cab|iso|db|asp|aspx|html|htm|rdp|temp)(?:\b)"
		find_images = r"(?:[^<>:\"\*\/\\\|\?\n]+\.)(?:jpg|gid|gmp|jpeg|png|tif|gif|bmp|tiff|svg)(?:\b)"
		find_programming = r"(?:[^<>:\"\*\/\\\|\?\n]+\.)(?:cpp|java|js|php|py|bat|c|pyc|py3|pyw|jar|eps|vbs|scr|cs|ps1|ps1xml|ps2|ps2xml|psc1|psc2|r|rb|php3|vbx)(?:\b)"
		find_workRelated = r"(?:[^<>:\"\*\/\\\|\?\n]+\.)(?:xls|xlsm|xlsx|ppt|pptx|doc|docx|pdf|wpd|odt|dodp|pps|key|diff|docm|eml|email|msg|pst|pub|sldm|sldx|wbk|xll|xla|xps|dbf|accdb|accde|accdr|accdt|sql|sqlite|mdb)(?:\b)"
		find_videoAudio = r"(?:[^<>:\"\*\/\\\|\?\n]+\.)(?:mp4|mpg|mpeg|avi|mp3|wav|aac|adt|adts|aif|aifc|aiff|cda|flv|m4a)(?:\b)"
		find_misc1 = r"(?:[^<>:\"\*\/\\\|\?\n]+\.)(?:reg|inf|application|gadget|msp|hta|cpl|msc|vb|vbe|jse|ws|wsf|wsc|wsh|scf|sh|csv|vmdk|cmx|vdi|yaml|raw|msh|msh1|msh1xml|msh2|msh2xml|mshxml|mst|ops|osd|pcd|pl|plg|prf|prg|printerexport|psd1|psdm1|pssc|pyo)(?:\b)"
		find_misc2 = r"(?:[^<>:\"\*\/\\\|\?\n]+\.)(?:swf|aru|shs|pgm|pif|vba|hlp|apk|dotm|xltm|xlam|pptm|potm|ppam|ppsm|css|chm|drv|vxd|isp|its|jnlp|ksh|mad|maf|mag|mam|maq|mar|mas|mat|mau|mav|maw|mcf|mda|mde|mdt|mdw|mdz|msu)(?:\b)"
		find_misc3 = r"(?:[^<>:\"\*\/\\\|\?\n]+\.)(?:md|info|epub|tga|url|sym|a\.out|btm|lua|ade|adp|app|appcontent-ms|appref-ms|bas|cdxml|cmd|cnt|crt|csh|der|diagcab|fxp|grp|hpj|ins|settingcontent-ms|shb|theme|udl|vbp|vsmacros|vsw|webpnp|website|wsb|xbap|xnk|pyz|sct|pyzw)(?:\b)"
		self.find_totalFiles = find_genericFiles+"|"+find_images+"|"+find_programming+"|"+find_workRelated+"|"+find_videoAudio+"|"+find_misc1+"|"+find_misc2+"|"+find_misc3
		self.find_totalFilesBeginning = "^"+find_genericFiles+"|^"+find_images+"|^"+find_programming+"|^"+find_workRelated+"|^"+find_videoAudio+"|^"+find_misc1+"|^"+find_misc2+"|^"+find_misc3
		
	def CommandLineArgs(self):
		valid_cmd_characters = r"(?:[A-Za-z0-9 \/\\=\-_:!@#\$%\^&\*\(\)><\.\"'`\{\};\[\]\+,\|]+)"
		find_cmdLine = r"(?:(?:cmd(?:\.exe)?)(?:\s+(?:\/[cCkKaAuUdDxXqQ]|\/[eEfFvV]:..|\/[tT]:[0-9a-fA-F])+)+)"
		find_powershell = r"""(?<![\w.-])powershell(?:\.exe)?(?=\s|["'](?:\s|$)|$)"""
		find_regCMD = r"(?:reg(?:\.exe)?(?:\s+(?:add|compare|copy|delete|export|import|load|query|restore|save|unload))+)"
		find_netCMD = r"(?:net(?:\.exe)?(?:\s+(?:accounts|computer|config|continue|file|group|help|helpmsg|localgroup|name|pause|print|send|session|share|start|statistics|stop|time|use|user|view))+)"
		find_schtasksCMD = r"(?:schtasks(?:\.exe)?\s+)(?:\/(?:change|create|delete|end|query|run))"
		find_netsh = r"(?:netsh(?:\.exe)?\s+(?:abort|add|advfirewall|alias|branchcache|bridge|bye|commit|delete|dhcpclient|dnsclient|dump|exec|exit|firewall|help|http|interface|ipsec|ipsecdosprotection|lan|namespace|netio|offline|online|popd|pushd|quit|ras|rpc|set|show|trace|unalias|    wfp|winhttp|winsock))"
		cmdline_args = find_cmdLine+valid_cmd_characters
		powershell_args= find_powershell+valid_cmd_characters
		reg_args = find_regCMD+valid_cmd_characters
		net_args = find_netCMD+valid_cmd_characters
		netsh_args = find_netsh+valid_cmd_characters
		schtask_args = find_schtasksCMD+valid_cmd_characters
		self.total_commandLineArguments = cmdline_args+"|"+powershell_args+ "|"+reg_args+"|"+net_args+"|"+netsh_args+"|"+schtask_args

	def Web(self):
		valid_web_ending1 = r"(?:\\|\/|\\\\|:)(?:[^\s\'\",]+)"
		valid_web_ending2 = r"(?:\b)"
		find_website = r"(?:(?:(?:http|https):\/\/|\bwww\.(?=[a-z0-9]))(?:[^\s\'\",]+))"
		find_doubleLetterDomains = r"(?:www)?(?:[^\\\s\'\",])+\.(?:cn|bd|it|ul|cd|ch|br|ml|ga|us|pw|eu|cf|uk|ws|zw|ke|am|vn|tk|gq|pl|ca|pe|su|de|me|au|fr|be|pk|th|it|nid|tw|cc|ng|tz|lk|sa|ru)"
		find_tripleLetterDomains = r"(?:www)?(?:[^\\\s\'\",])+\.(?:xyz|top|bar|cam|sbs|org|win|arn|moe|fun|uno|mail|stream|club|vip|ren|kim|mom|pro|gdn|biz|ooo|xin|cfd|men|com|net|edu|gov|mil|org|int)"
		find_4LettersDomains = r"(?:www)?(?:[^\\\s\'\",])+\.(?:host|rest|shot|shop|buss|cyou|surf|info|help|life|best|live|archi|acam|load|part|mobi|loan|asia|jetzt|email|space|site|date|want|casa|link|bond|store|click|work|mail)"
		find_5MoreDomains = r"(?:www)?(?:[^\\\s\'\",])+\.(?:monster|name|reset|quest|finance|cloud|kenya|accountants|support|solar|online|yokohama|ryukyu|country|download|website|racing|digital|tokyo|world)"
		find_2_valid1 = find_doubleLetterDomains + valid_web_ending1
		find_2_valid2 = find_doubleLetterDomains + valid_web_ending2
		find_3_valid1 = find_tripleLetterDomains + valid_web_ending1
		find_3_valid2 = find_tripleLetterDomains + valid_web_ending2
		find_4_valid1 = find_4LettersDomains + valid_web_ending1
		find_4_valid2 = find_4LettersDomains + valid_web_ending2
		find_5_valid1 = find_5MoreDomains + valid_web_ending1
		find_5_valid2 = find_5MoreDomains + valid_web_ending2
		find_genericTLD = r"(?:(?:[A-Za-z\.])+\.(?:[A-Za-z0-9]{2,63}))"
		find_ftp = r"(?:(?:ftp):\/\/(?:[\S]+))"
		octet = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
		productVersions = ("Chrome", "Chromium", "Firefox", "Safari", "Version", "Edg", "Edge", "OPR", "AppleWebKit", "Mozilla", "CriOS", "FxiOS")
		versionBoundary = "".join(r"(?<!\b" + name + r"/)" for name in productVersions)
		find_ipAddress = (r"(?<![\w.])" + versionBoundary + octet + r"(?:\." + octet + r"){3}"
		                  + r"(?!\w|\.[\w.])(?::[0-9]+)?(?:/[^\s'\",<>]*)?")
		self.total_webTraffic = find_website+"|"+find_ftp+"|"+find_ipAddress+"|"+find_2_valid1+"|"+find_2_valid2+"|"+find_3_valid1+"|"+find_3_valid2+"|"+    find_4_valid1+"|"+find_4_valid2+"|"+find_5_valid1+"|"+find_5_valid2

	def Registry(self):
		find_HKEY = r"(?<![\w])(?:HKEY_[A-Z0-9_]+|HKLM|HKCU|HKCC|HKCR|HKU):?(?:\\[^\\\n]+)+"
		find_CurrentUser = r"(?:(?:AppEvents|Console|Control Panel|Environment|EUDC|Identities|Keyboard Layout|Network|Printers|Remote|Software|System|Uninstall|Volatile Environment)(?:\\[^\n]+)+)"
		find_LocalMachine = r"(?:(?:SOFTWARE|SYSTEM|HARDWARE|SAM|BCD00000000)(?:\\[^\n]+){+)"
		find_Users = r"(?<![\w.-])(?:\.DEFAULT|S-[0-9]+-[0-9]+(?:-[0-9]+)*(?:_Classes)?)(?:\\[^\n]+)+"
		find_CurrentConfig = r"(?:(?:SOFTWARE|SYSTEM)(?:\\[^\n]+)+)"
		self.total_Registry = find_HKEY + "|" + find_CurrentUser + "|" + find_LocalMachine + "|" + find_Users + "|" + find_CurrentConfig

	def ExeDLL(self):
		self.find_exe_dll = r"""(?<![\w.$%~+-])(?:(?:[A-Za-z]:[\\/]|\\\\|\.{1,2}[\\/]|%[\w() -]+%[\\/])[^<>"'|*?\r\n]*?|[^\s\\/<>"'|*?,;:\[\]]+(?:[\\/][^\s\\/<>"'|*?,;:\[\]]+)*)\.(?:exe|dll)(?![\w.])"""


	def executablePaths(self, value):
		for text in self.pathTexts(value):
			yield from self.executablePathsFromText(text)

	def executablePathsFromText(self, text):
		import ntpath
		if not re.search(r'\.(?:exe|dll)\b', text, re.IGNORECASE):
			return
		wasPointer = re.match(r"^\s*0x[\da-fA-F]+\s*->", text) is not None
		text = re.sub(r"^\s*0x[\da-fA-F]+\s*->\s*", "", text).strip()
		quoted = len(text) >= 2 and text[0] in ('"', "'") and text[-1] == text[0]
		if quoted:
			text = text[1:-1]
		if (wasPointer or quoted or ntpath.isabs(text)) and not re.search(r'[<>"|*?\r\n]', text):
			if re.search(r'\.(?:exe|dll)$', text, re.IGNORECASE) and len(re.findall(r'\.(?:exe|dll)\b', text, re.IGNORECASE)) == 1:
				yield ntpath.normpath(text)
				return
		for name in re.findall(self.find_exe_dll, text, re.IGNORECASE):
			yield ntpath.normpath(name)


class FileTransactionArtifacts:
	def __init__(self, owner, identifier, description):
		self.owner = owner
		self.record = {'id': identifier, 'description': description, 'outcome': 'active', 'operations': []}
		owner.file_transactions.append(self.record)
		self.origins = []
		self.names = {}
		self.replaced = set()
		self.details = []
		self.io = {}
		self.locations = {}
		self.removedDirectories = {}

	def identity(self, path, created=False):
		key = path.casefold()
		if created or key not in self.names:
			self.names[key] = (len(self.origins), path)
			self.origins.append(None if created else path)
		return self.names[key][0]

	def namespace(self, operation, path, node, name, shadow, destination=None, target=None, replacing=False):
		row = {'operation': operation, 'path': path}
		key = path.casefold()
		self.locations[key] = (node, name, shadow, operation == 'removeDirectory')
		if operation == 'removeDirectory':
			self.removedDirectories[key] = path
		else:
			token = self.identity(path, operation == 'create')
			if operation in ('move', 'delete'):
				del self.names[key]
			if operation == 'move':
				row['destination'] = destination
				dest = destination.casefold()
				if replacing:
					self.replaced.add(self.identity(destination))
				self.names[dest] = (token, destination)
				self.locations[dest] = target
		self.record['operations'].append(row)

	def transfer(self, path, writing, count, ranges, version):
		token = self.identity(path)
		key = (token, path.casefold(), writing, tuple(ranges))
		row = self.io.get(key)
		if row is None:
			row = {'operation': 'write' if writing else 'read', 'path': path, 'count': 0, 'bytes': 0}
			if ranges:
				row['ranges'] = [{'offset': offset, 'length': length} for offset, length in ranges]
			self.io[key] = row
			self.record['operations'].append(row)
			self.details.append((token, row))
		row['count'] += 1
		row['bytes'] += count
		self.locations.setdefault(path.casefold(), (version['node'], version['name'], version['shadow'], False))

	def detail(self, path, operation, version, **values):
		row = {'operation': operation, 'path': path, **values}
		self.record['operations'].append(row)
		self.details.append((self.identity(path), row))
		self.locations.setdefault(path.casefold(), (version['node'], version['name'], version['shadow'], values.get('kind') == 'directory'))

	def notify(self, path, action, filters):
		location = self.locations.get(path.casefold())
		if not location:
			return
		parent, name, shadow, directory = location
		if parent is None or not getattr(parent.watchRoot, 'recordWatchCount', 0):
			return
		from .emuSubsystems import DirectoryRecords
		from .sharem_filesystem import fileMetadata
		metadata = fileMetadata(shadow, '' if directory else name, directory)
		DirectoryRecords.changed(parent, name, action, filters, metadata)

	def finish(self, commit, reason):
		self.record['outcome'] = 'committed' if commit else 'rolledBack'
		self.record['reason'] = reason
		if not commit:
			return
		final = {token: path for token, path in self.names.values()}
		for token, origin in enumerate(self.origins):
			dest = final.get(token)
			if origin is None and dest is not None:
				self.owner.files_create.append(dest)
				self.notify(dest, 1, 1)
			elif origin is not None and dest is None and (token not in self.replaced or origin.casefold() not in self.names):
				self.owner.files_delete.append(origin)
				self.notify(origin, 2, 1)
			elif origin is not None and dest is not None and origin.casefold() != dest.casefold():
				self.owner.files_move.append((origin, dest))
				self.notify(origin, 4, 1)
				self.notify(dest, 5, 1)
		modified = {}
		for token, row in self.details:
			path = final.get(token)
			if path is None or path.casefold() in self.removedDirectories:
				continue
			op = row['operation']
			if op in ('read', 'write'):
				ranges = [(r['offset'], r['length']) for r in row.get('ranges', ())]
				self.owner.recordFileIo(path, op == 'write', row['bytes'], ranges=ranges, transfers=row['count'])
				if op == 'write':
					modified[path] = modified.get(path, 0) | 24
			elif op == 'resize':
				self.owner.recordFileResize(path, row['before'], row['after'], row['method'])
				modified[path] = modified.get(path, 0) | 8
			elif op == 'metadata':
				self.owner.metadata_changes.append((path, row['kind'], row['field'], row['before'], row['after']))
				bit = {'attributes': 4, 'write': 16, 'access': 32, 'creation': 64}.get(row['field'], 0)
				modified[path] = modified.get(path, 0) | bit
		for path, filters in modified.items():
			self.notify(path, 3, filters)
		for path in self.removedDirectories.values():
			self.owner.directories_removed.append(path)
			self.notify(path, 2, 2)


class RegistryArtifacts:
	software = ('software', 'microsoft')
	current = software + ('windows', 'currentversion')
	winnt = software + ('windows nt', 'currentversion')

	@staticmethod
	def parts(path):
		if path.startswith('\\\\'):
			path = path.lstrip('\\').partition('\\')[2]
		parts = path.casefold().strip('\\').split('\\')
		if parts[0] not in ('hkey_current_user', 'hkey_local_machine', 'hkey_users'):
			return '', ()
		hive, tail = parts[0], parts[1:]
		if hive == 'hkey_users':
			if not tail or not (tail[0].startswith('s-1-') or tail[0] == '.default'):
				return '', ()
			hive, tail = 'hkey_current_user', tail[1:]
		if hive == 'hkey_local_machine' and tail[:2] == ['software', 'wow6432node']:
			tail = ['software'] + tail[2:]
		return hive, tuple(tail)

	@classmethod
	def category(cls, path, name):
		hive, p = cls.parts(path)
		machine = hive == 'hkey_local_machine'
		v = name.casefold() if name is not None else ''
		if machine and (p[:1] == ('sam',) or p[:3] == ('security', 'policy', 'secrets')):
			return 'credentials'
		if machine and p in (('system','currentcontrolset','control','nls','language'), ('system','currentcontrolset','control','nls','locale')) or hive == 'hkey_current_user' and p == ('control panel','international'):
			return 'discovery'
		if not v or v == '(default)':
			return ''
		if p in (cls.current + ('run',), cls.current + ('runonce',), cls.current + ('policies','explorer','run')):
			return 'persistence'
		if p == cls.winnt + ('winlogon',) and (v == 'shell' or machine and v == 'userinit'):
			return 'persistence'
		if hive == 'hkey_current_user' and (p == ('environment',) and v == 'userinitmprlogonscript' or p == ('control panel','desktop') and v == 'scrnsave.exe' or p == cls.winnt + ('windows',) and v in ('load','run')):
			return 'persistence'
		if p in (cls.current + ('explorer','shell folders'), cls.current + ('explorer','user shell folders')) and v in ('startup','common startup'):
			return 'persistence'
		if machine and p[:4] == ('software','microsoft','active setup','installed components') and len(p) == 5 and v == 'stubpath':
			return 'persistence'
		if machine and len(p) >= 4 and p[0] == 'system' and (p[1] == 'currentcontrolset' or re.fullmatch(r'controlset[0-9]{3}', p[1])):
			if p[2] == 'services' and (len(p) == 4 and v in ('imagepath','start') or len(p) == 5 and p[4] == 'parameters' and v == 'servicedll'):
				return 'persistence'
			if p[2:5] == ('control', 'print', 'monitors') and len(p) == 6 and v == 'driver':
				return 'persistence'
			if p[2:5] == ('control','print','environments') and len(p) == 8 and p[6] == 'print processors' and v == 'driver':
				return 'persistence'
		return ''

	@staticmethod
	def display(row):
		text = row['operation'] + ' ' + row['path']
		if 'value' in row:
			text += ' [' + row['value'] + ']'
		if 'data' in row:
			text += ' = ' + row['data']
		if 'destination' in row:
			text += ' -> ' + row['destination']
		if 'file' in row:
			text += ' | ' + row['file']
		if 'backup' in row:
			text += ' | ' + row['backup']
		if 'outcome' in row:
			text += ' (' + row['outcome'] + ')'
		if 'view' in row:
			text += ' [' + str(row['view']) + '-bit view]'
		if row.get('count', 1) > 1:
			text += ' x' + str(row['count'])
		return text


class DesktopActivity:
	titles = {'dialogs': 'Dialogs', 'shutdownRequests': 'Shutdown Requests', 'clipboardActivity': 'Clipboard Activity', 'windowsHooks': 'Windows Hooks'}

	def __init__(self):
		self.groups = {}

	def record(self, group, row):
		self.groups.setdefault(group, []).append(row)

	def windowsHook(self, api, outcome, hook=None, **fields):
		if hook is not None:
			fields.update(handle=hex(hook['handle'].value), kind=hook['handle'].name, scope='thread' if hook['threadId'] else 'desktop', threadId=hook['threadId'], routine=hex(hook['routine']))
			if hook.get('path'):
				fields['module'] = hook['path']
			if 'moduleHandle' in hook:
				fields['moduleHandle'] = hex(hook['moduleHandle'])
		self.record('windowsHooks', dict(api=api, outcome=outcome, **fields))

	@staticmethod
	def text(row):
		parts = [row['api'], row['outcome']]
		if row['outcome'] == 'answered':
			parts[1] = f"{row['answer']} ({row['responseSource']})"
		for key, value in row.items():
			if key in ('api', 'outcome', 'source', 'time', 'result', 'buttons', 'answer', 'responseSource'):
				continue
			if key == 'buttonNames':
				key, value = 'buttons', '/'.join(value)
			elif key in ('caption', 'text', 'formatName', 'module', 'machine'):
				value = repr(value)
			elif key in ('errorCode', 'status', 'style', 'flags', 'reasonCode', 'hardErrorStatus'):
				value = hex(value)
			parts.append(f'{key}={value}')
		return ' | '.join(parts)


class IdentityActivity:
	titles = {'credentialActivity': 'Credential Activity', 'dataProtection': 'Data Protection', 'accountActivity': 'Account Activity', 'certificateActivity': 'Certificate Activity'}

	def __init__(self):
		self.groups = {}

	def record(self, group, api, operation, details, error=0):
		from .reverseLookUps import ReverseLookUps
		row = dict(api=api, operation=operation, **details)
		if 'type' in row and row['type'] in ReverseLookUps.credentialTypes:
			row['typeName'] = ReverseLookUps.credentialTypes[row['type']]
		if error:
			row.update(outcome='failed', errorCode=error)
			if group == 'accountActivity':
				name = ReverseLookUps.netAccountStatus.get(error)
			elif group == 'certificateActivity':
				name = {0x80092005: 'CRYPT_E_EXISTS', 0x8009310B: 'CRYPT_E_ASN1_BADTAG'}.get(error)
			else:
				name = None
			name = name or ReverseLookUps.ErrorCodes.get(error)
			if name:
				row['errorName'] = name
		else:
			row.setdefault('outcome', 'succeeded')
		self.groups.setdefault(group, []).append(row)

	@staticmethod
	def text(row):
		parts = [row['api'], row['outcome']]
		for field in ('machine', 'account', 'target', 'typeName', 'filter', 'count', 'scope', 'inputBytes', 'outputBytes', 'storeHandle', 'storeSource', 'sourcePath', 'dispositionName', 'submittedSha256', 'storedSha256', 'previousSha256'):
			if field in row:
				value = row[field]
				if field == 'filter' and value is None:
					value = '(all)'
				parts.append(f'{field}={value}')
		if 'type' in row and 'typeName' not in row:
			parts.append(f"type={row['type']}")
		if 'disposition' in row and 'dispositionName' not in row:
			parts.append(f"disposition={row['disposition']}")
		if 'errorCode' in row:
			status = f"{row['errorCode']:#x}"
			if 'errorName' in row:
				status = f"{row['errorName']} ({status})"
			parts.append('error=' + status)
		return ' | '.join(parts)


class NetworkActivity:
	def __init__(self):
		self.sequence = 0
		self.grouped = {}
		self.urls = set()
		self.web = set()
		self.events = []

	def repeated(self, api, stage, endpoint, mode, outcome, **fields):
		key = (api, stage, endpoint, mode, outcome, tuple(sorted(fields.items())))
		self.sequence += 1
		row = self.grouped.get(key)
		if row is None:
			row = self.record(api, stage, endpoint, mode, outcome, **fields)
			row.update(first=self.sequence, count=0)
			self.grouped[key] = row
		row.update(last=self.sequence, count=row['count'] + 1)
		return row

	@staticmethod
	def clientNames(body):
		def vector(data, pos, width):
			if pos + width > len(data):
				raise ValueError
			begin = pos + width
			end = begin + int.from_bytes(data[pos:begin], 'big')
			if end > len(data):
				raise ValueError
			return data[begin:end], end

		_, pos = vector(body, 34, 1)
		_, pos = vector(body, pos, 2)
		_, pos = vector(body, pos, 1)
		if pos == len(body):
			return ()
		extensions, end = vector(body, pos, 2)
		if end != len(body):
			raise ValueError
		pos = 0
		names = []
		while pos < len(extensions):
			kind = extensions[pos:pos+2]
			extension, pos = vector(extensions, pos+2, 2)
			if kind != b'\x00\x00':
				continue
			values, end = vector(extension, 0, 2)
			if end != len(extension) or not values:
				raise ValueError
			offset = 0
			while offset < len(values):
				kind = values[offset]
				value, offset = vector(values, offset+1, 2)
				if kind == 0:
					if not value or len(value) > 255 or any(c < 33 or c > 126 for c in value):
						raise ValueError
					names.append(value.decode('ascii'))
		return tuple(names)

	def inspectTls(self, state, peer, data):
		if state.get('tlsObserved') or not data or state['type'] != 1 or not peer:
			return
		probe = state.get('tlsObservation')
		if probe is None:
			if data[0] != 22:
				state['tlsObserved'] = True
				return
			probe = state['tlsObservation'] = (bytearray(), bytearray())
			self.repeated('send', 'tlsClientHello', peer, state['network']['mode'], 'started')
		wire, handshake = probe
		outcome = 'unparsed'
		names = ()
		try:
			wire.extend(data[:65541-len(wire)])
			while len(wire) >= 5:
				if wire[0] != 22 or wire[1] != 3 or wire[2] > 4:
					break
				size = int.from_bytes(wire[3:5], 'big')
				if size > 18432 or len(handshake) + size > 65536:
					break
				if len(wire) < 5 + size:
					return
				handshake.extend(wire[5:5+size])
				del wire[:5+size]
				if len(handshake) >= 4:
					size = int.from_bytes(handshake[1:4], 'big')
					if handshake[0] != 1 or size > 65532:
						break
					if len(handshake) >= size+4:
						names = self.clientNames(handshake[4:4+size])
						outcome = 'observed' if names else 'noServerName'
						break
			else:
				return
		except (ValueError, IndexError):
			pass
		state['tlsObserved'] = True
		state.pop('tlsObservation', None)
		state['reportTlsClient'] = outcome in ('observed', 'noServerName')
		if names:
			for name in names:
				self.repeated('send', 'tlsClientHello', peer, state['network']['mode'], outcome, serverName=name)
		else:
			self.repeated('send', 'tlsClientHello', peer, state['network']['mode'], outcome)

	def observe(self, endpoint):
		if not endpoint or endpoint in self.web:
			return
		from ipaddress import ip_address
		from urllib.parse import urlsplit
		host = endpoint
		if endpoint.lower().startswith(('tcp://', 'udp://', 'http://', 'https://', 'ftp://')):
			try:
				host = urlsplit(endpoint).hostname
			except ValueError:
				return
			if not host:
				return
			self.web.add(endpoint)
		elif endpoint.startswith('[') or endpoint.count(':') == 1 and endpoint.rpartition(':')[2].isdigit():
			try:
				host = urlsplit('//' + endpoint).hostname
			except ValueError:
				return
		try:
			ip_address(host)
		except (ValueError, TypeError):
			return
		self.web.update((endpoint, host))

	def record(self, api, operation, endpoint, mode, outcome, **fields):
		self.observe(endpoint)
		if endpoint and operation == 'serverHandle' and outcome == 'handleCreated':
			self.web.add(endpoint)
		row = dict(api=api, operation=operation, endpoint=endpoint, mode=mode, outcome=outcome, **fields)
		self.events.append(row)
		return row

	def http(self, api, original, method, mode, outcome, response=None, error=None):
		fields = {'method': method}
		endpoint = original
		if response is not None:
			endpoint = response['url']
			fields.update(method=response['requestMethod'], status=response['status'], responseBytes=len(response['body']))
			if endpoint != original:
				fields['requestedUrl'] = original
				fields['requestedMethod'] = method
		if error is not None:
			fields['errorCode'] = error
		self.record(api, 'http', endpoint, mode, outcome, **fields)

	def requestResult(self, api, handle, success, stage, mode, error):
		state = getattr(handle, 'data', None)
		if not isinstance(state, dict) or not state.get('originalUrl') or not state.get('method'):
			return
		response = None
		if success and stage == 'responseReceived':
			response = state['response'] if state.get('family') == 'winhttp' else state
		self.http(api, state['originalUrl'], state['method'], mode, stage if success else 'failed', response=response, error=None if success else error)

	def transfer(self, artifacts, api, endpoint, mode, direction, path, size, wireSize, digest, writeDetail=None, requestedUrl=None):
		fields = dict(direction=direction, path=path, fileBytes=size, transferredBytes=wireSize, md5=digest)
		if writeDetail:
			fields['disposition'] = writeDetail['disposition']
			if 'previousSize' in writeDetail:
				artifacts.recordFileResize(path, writeDetail['previousSize'], size, api)
			if writeDetail['disposition'] == 'created':
				artifacts.files_create.append(path)
		if requestedUrl and requestedUrl != endpoint:
			fields['requestedUrl'] = requestedUrl
		self.record(api, 'fileTransfer', endpoint, mode, 'completed', **fields)
		artifacts.path_artifacts.append(path)
		artifacts.files_hashes.append((path, digest))
		if direction == 'download':
			artifacts.recordFileIo(path, True, size)

	@staticmethod
	def text(row):
		parts = [row['api'], row['operation'], row['outcome'], row['mode']]
		if 'method' in row:
			parts.append(row['method'])
		parts.append(row['endpoint'])
		if 'requestedUrl' in row:
			parts.append('requested ' + (row['requestedMethod'] + ' ' if 'requestedMethod' in row else '') + row['requestedUrl'])
		if 'status' in row:
			parts.append('HTTP ' + str(row['status']) + ', ' + str(row['responseBytes']) + ' response bytes')
		if 'errorCode' in row:
			parts.append('error ' + str(row['errorCode']))
		if 'path' in row:
			parts.extend([row['direction'], row['path'], str(row['fileBytes']) + ' file bytes', str(row['transferredBytes']) + ' transferred bytes', 'MD5 ' + row['md5']])
		if 'disposition' in row:
			parts.append(row['disposition'])
		if 'boundEndpoint' in row:
			parts.append('bound ' + row['boundEndpoint'])
		if 'message' in row:
			parts.append(row['message'])
		if 'site' in row:
			parts.append('site ' + row['site'])
		if 'preview' in row:
			parts.append('attempted ' + row['preview'])
		if 'serverName' in row:
			parts.append('SNI ' + row['serverName'])
		if 'count' in row:
			parts.append(f"count={row['count']} first={row['first']} last={row['last']}")
		return ' | '.join(parts)


class ProcessActivity:
	def __init__(self):
		self.events = []
		self.reads = {}

	@staticmethod
	def callerPid(em):
		process = getattr(em, 'process', None)
		if process is not None:
			return process.processInfo.getProcessID()
		from .sim_values import emuSimVals
		return emuSimVals.getCurrentProcessId()

	def record(self, em, operation, **details):
		row = {'operation': operation, 'callerPid': self.callerPid(em), **details}
		self.events.append(row)
		return row

	def created(self, em, child, thread):
		metadata = child.processInfo
		startup = child.startup
		row = self.record(em, 'create', targetPid=metadata.getProcessID(), parentPid=metadata.getPPID(), image=startup['imagePath'], workingDirectory=startup.get('currentDirectory'), hasInitialThread=thread is not None)
		if thread is not None:
			row['initialTid'] = thread.threadId
			row['createdSuspended'] = bool(child.creationFlags & 4)
		if startup.get('commandLine') is not None:
			row['commandLine'] = startup['commandLine']
			row['commandLineSource'] = startup.get('commandLineSource', 'modeled')
		child.creationRecord = row

	def read(self, em, target, api, requested, completed, status):
		actor = self.callerPid(em)
		targetPid = target.processInfo.getProcessID()
		if actor == targetPid or (not completed and status != 'success'):
			return
		key = (actor, targetPid, api, status)
		if key not in self.reads:
			self.reads[key] = self.record(em, 'readMemory', targetPid=targetPid, image=target.processInfo.getName(), api=api, outcome=status, count=0, requestedBytes=0, completedBytes=0)
		row = self.reads[key]
		row['count'] += 1
		row['requestedBytes'] += requested
		row['completedBytes'] += completed

	@staticmethod
	def text(row):
		operation = row['operation']
		actor = 'PID ' + str(row['callerPid'])
		if 'targetPid' in row:
			actor += ' -> PID ' + str(row['targetPid'])
		if operation == 'create':
			line = f"{actor} created {row['image']} (parent PID {row['parentPid']})"
			if row['hasInitialThread']:
				line += f"; initial TID {row['initialTid']}; created suspended={row['createdSuspended']}"
			else:
				line += '; no initial thread'
			if row.get('workingDirectory') is not None:
				line += '; directory=' + row['workingDirectory']
			if 'commandLine' in row:
				line += '; command (' + row['commandLineSource'] + ')=' + row['commandLine']
			return line
		if operation == 'readMemory':
			return f"{actor} {row['api']} {row['image']}; {row['completedBytes']}/{row['requestedBytes']} bytes, calls={row['count']}, {row['outcome']}"
		if operation == 'dump':
			line = f"{actor} MiniDumpWriteDump {row['image']} -> {row['path']}; {row['bytes']} bytes, type={row['dumpType']:#x}"
			if 'fileTransactionId' in row:
				line += '; file transaction=' + str(row['fileTransactionId'])
			if 'capture' in row:
				line += '; archive=' + row['capture']['archive'] + ', member=' + row['capture']['member']
			return line
		if operation == 'terminate':
			return f"{actor} terminated {row['image']} ({row['source']}); exit={row['exitCode']:#x}"
		if operation == 'commandRequest':
			return f"{actor} {row['api']} requested command: {row['commandLine']}"
		line = f"{actor} {row['informationClass']} {row['action']}; handle={row['handle']}"
		if 'requestedValue' in row:
			line += '; requested=' + str(row['requestedValue'])
		if 'previousValue' in row:
			line += '; previous=' + str(row['previousValue'])
		return line + f"; {row['outcome']}, {row['status']} ({row['statusCode']})"


class Artifacts_emulation:
	def __init__(self):
		self.correlation = []

		self.path_artifacts = []
		self.path_copy = []
		self.path_move = []

		self.file_artifacts = []
		self.files_create = []
		self.files_write = []
		self.files_delete = []
		self.files_access= []
		self.files_copy = []
		self.files_move = []
		self.files_hashes = []
		self.directories_created = []
		self.directories_removed = []
		self.files_links = []
		self.metadata_changes = []
		self.file_io = {}
		self.mapped_writes = {}
		self.file_resizes = []
		self.file_transactions = []

		self.commandLine_artifacts = []
		self.commandLine_HookApis = set()

		self.web_artifacts = []

		self.exe_dll_artifacts = []

		self.registry_artifacts = []
		self.registry_transactions = {}
		self.registry_activity = {}
		self.registry_findings = {}
		self.registry_edit_keys = set()
		self.registry_add_keys = set()
		self.registry_delete_keys = set()
		self.registry_misc = set()
		self.registry_persistence = set()
		self.registry_credentials = set()
		self.registry_discovery = set()
		self.reg_HKCR = set()
		self.reg_HKCU = set()
		self.reg_HKLM = set()
		self.reg_HKU = set()
		self.reg_HKCC = set()
		

	def processActivity(self):
		activity = getattr(self, 'process_activity', None)
		if activity is None:
			activity = self.process_activity = ProcessActivity()
		return activity

	def processRecords(self):
		activity = getattr(self, 'process_activity', None)
		return activity.events if activity is not None else ()

	@property
	def desktop_activity(self):
		if not hasattr(self, '_desktopActivity'):
			self._desktopActivity = DesktopActivity()
		return self._desktopActivity

	@property
	def identity_activity(self):
		if not hasattr(self, '_identityActivity'):
			self._identityActivity = IdentityActivity()
		return self._identityActivity

	@property
	def network_activity(self):
		if not hasattr(self, '_networkActivity'):
			self._networkActivity = NetworkActivity()
		return self._networkActivity

	def webRecords(self):
		values = {tuple(value) if isinstance(value, list) else value for value in self.web_artifacts}
		return values.union(self.network_activity.web)

	def recordFileIo(self, path, writing, count, node=None, ranges=(), transfers=1):
		if not count:
			return
		version = getattr(node, 'transactionVersion', None)
		if version is not None:
			version['transaction']['artifacts'].transfer(path, writing, count, ranges, version)
			return
		key = path.casefold()
		row = self.file_io.get(key)
		if row is None:
			row = {'path': path, 'readBytes': 0, 'writtenBytes': 0, 'reads': 0, 'writes': 0}
			self.file_io[key] = row
			self.path_artifacts.append(path)
		operations, total = ('writes', 'writtenBytes') if writing else ('reads', 'readBytes')
		if row[operations] == 0:
			(self.files_write if writing else self.files_access).append(row['path'])
		row[operations] += transfers
		row[total] += count
		for offset, length in ranges:
			mappedKey = (key, offset, length)
			if mappedKey not in self.mapped_writes:
				self.mapped_writes[mappedKey] = {'path': row['path'], 'offset': offset, 'length': length, 'flushes': 0}
			self.mapped_writes[mappedKey]['flushes'] += transfers

	def recordFileResize(self, path, before, after, operation, node=None):
		if before == after:
			return
		version = getattr(node, 'transactionVersion', None)
		if version is not None:
			version['transaction']['artifacts'].detail(path, 'resize', version, before=before, after=after, method=operation)
		else:
			self.file_resizes.append({'path': path, 'before': before, 'after': after, 'operation': operation})

	def recordMetadata(self, path, directory, before, changes, node=None):
		for field, value in changes.items():
			if before[field] != value:
				kind = 'directory' if directory else 'file'
				version = getattr(node, 'transactionVersion', None)
				if version is not None:
					version['transaction']['artifacts'].detail(path, 'metadata', version, kind=kind, field=field, before=hex(before[field]), after=hex(value))
				else:
					self.metadata_changes.append((path, kind, field, hex(before[field]), hex(value)))

	def removeDuplicates(self):
		#convert to set
		self.path_artifacts = set(self.path_artifacts)
		self.file_artifacts = set(self.file_artifacts)
		self.commandLine_artifacts = set(self.commandLine_artifacts)
		self.web_artifacts = set(self.web_artifacts)
		self.exe_dll_artifacts = set(self.exe_dll_artifacts)
		self.registry_misc = self.registry_misc - self.registry_add_keys
		self.files_create = set(self.files_create)
		self.files_write = set(self.files_write)
		self.files_delete = set(self.files_delete)
		self.files_access = set(self.files_access)
		self.files_copy = set(self.files_copy)
		self.files_move = set(self.files_move)
		self.files_hashes = set(self.files_hashes)
		self.path_copy = set(self.path_copy)
		self.path_move = set(self.path_move)
		self.correlation = set(self.correlation)
		#This will need to be built out better in the future, currently we do not have any functions that edit/delete with special values we want such as desktop being passed into it.
		#self.registry_misc = self.registry_misc - self.registry_edit_keys
		#self.registry_misc = self.registry_misc - self.registry_delete_keys
		#remove regex picking up file/web artifacts that are duplicates
		## EX.
		##		warpeace3498tols.pdf <-- removes this
		##		warpeace3498tols.pdf : bdb4133424ef3125be7259eea3f156d0
		self.web_artifacts = self.dupRemoveArtifacts(self.web_artifacts)
		self.file_artifacts = self.dupRemoveArtifacts(self.file_artifacts)
		#remove any objects like ***<beast.beast.DLLs.emu_helpers.handles.Handle object at 0x0327E9D0>*** that get picked up from the regex
		self.removeObjectsFromDLLS()

		#convert back
		self.correlation = list(self.correlation)
		self.path_copy = list(self.path_copy)
		self.path_move = list(self.path_move)
		self.files_hashes = list(self.files_hashes)
		self.files_copy = list(self.files_copy)
		self.files_move = list(self.files_move)
		self.files_create = list(self.files_create)
		self.files_write = list(self.files_write)
		self.files_delete = list(self.files_delete)
		self.files_access = list(self.files_access)
		self.path_artifacts = list(self.path_artifacts)
		self.file_artifacts = list(self.file_artifacts)
		self.commandLine_artifacts = list(self.commandLine_artifacts)
		self.web_artifacts = list(self.web_artifacts)
		self.exe_dll_artifacts = list(self.exe_dll_artifacts)

	def combineRegexEmuCMDline(self):
		self.commandLine_artifacts = set(self.commandLine_artifacts)|self.commandLine_HookApis
		self.commandLine_artifacts = list(self.commandLine_artifacts)

	def recordRegistry(self, operation, path, value=None, data=None, view=0, **details):
		if not path:
			return
		path = str(path)
		if path.startswith('TxR_') and '\\' in path:
			from .registry import RegistryKeys
			prefix, _, path = path.partition('\\')
			root = RegistryKeys.get(prefix)
			if root is None:
				return
			if 'destination' in details:
				details['destination'] = details['destination'].removeprefix(prefix + '\\')
			entry = {'operation': operation, 'path': path, **details}
			if value is not None:
				entry['value'] = value
			if view in (0x100, 0x200):
				entry['view'] = 32 if view == 0x200 else 64
			root.registryTransaction.report['pending'].append(entry)
			root.registryTransaction.events.append((self, (operation, path, value, data, view), details))
			return
		fields = {'operation': operation, 'path': path, **details}
		if value is not None:
			fields['value'] = value or '(Default)'
		if view in (0x100, 0x200):
			fields['view'] = 32 if view == 0x200 else 64
		category = RegistryArtifacts.category(path, value)
		if data is not None and category != 'credentials':
			fields['data'] = str(data)
		readOnly = operation in ('openKey','readValue','queryValue','enumerateValue','queryKey','enumerateKey')
		signature = tuple(fields.items())
		if readOnly:
			key = signature
		elif signature == getattr(self, 'lastRegistryMutation', None):
			key = self.lastRegistryMutationIndex
		else:
			key = len(self.registry_activity)
			self.lastRegistryMutation, self.lastRegistryMutationIndex = signature, key
		if key in self.registry_activity:
			self.registry_activity[key]['count'] += 1
		else:
			self.registry_activity[key] = dict(fields, count=1)
		if details.get('outcome') not in (None, 'committed'):
			return
		if operation == 'createKey':
			self.registry_add_keys.add(path)
		elif operation == 'setValue':
			self.registry_edit_keys.add((path, fields['value'], fields.get('data', '')))
		elif operation == 'deleteValue':
			self.registry_delete_keys.add((path, fields['value']))
		elif operation == 'deleteKey':
			self.registry_delete_keys.add(path)
		if not category:
			return
		if category == 'persistence' and operation not in ('setValue', 'deleteValue', 'renameIn', 'renameOut'):
			return
		if category == 'credentials' and operation not in ('readValue','queryValue','enumerateValue','setValue','deleteValue','deleteKey','openKey'):
			return
		if category == 'discovery' and operation not in ('readValue','queryValue','enumerateValue','queryKey','enumerateKey','openKey'):
			return
		record = {k:v for k,v in fields.items() if k != 'data'}
		if category == 'persistence':
			record['effect'] = {'setValue':'valueSet','deleteValue':'valueRemoved','renameIn':'renamedIntoLocation','renameOut':'renamedOutOfLocation'}[operation]
		groupKey = tuple(record.items()) if readOnly else key
		self.registry_findings[groupKey] = dict(record, category=category)
		getattr(self, 'registry_' + category).add(RegistryArtifacts.display(record))

	def regTechniquesFind(self):
		if not hasattr(self, 'registry_activity'):
			self.registry_activity, self.registry_findings = {}, {}
			self.registry_persistence, self.registry_credentials, self.registry_discovery = set(), set(), set()
		covered = {(r['operation'], r['path'], r.get('value')) for r in self.registry_activity.values()}
		for group, default in ((self.registry_add_keys,'createKey'), (self.registry_edit_keys,'setValue'), (self.registry_delete_keys,'deleteKey')):
			for item in tuple(group):
				parts = item if isinstance(item, tuple) else (item,)
				path = parts[0]
				name = parts[1] if len(parts) > 1 else None
				op = 'deleteValue' if default == 'deleteKey' and name is not None else default
				if (op, path, name) not in covered and (op != 'setValue' or name is not None):
					self.recordRegistry(op, path, name, parts[2] if len(parts) > 2 else None)

	def hierarchyFind(self):
		hives = {'hkey_classes_root':self.reg_HKCR,'hkey_current_user':self.reg_HKCU,'hkey_local_machine':self.reg_HKLM,'hkey_users':self.reg_HKU,'hkey_current_config':self.reg_HKCC}
		for record in self.registry_activity.values():
			for path in (record['path'], record.get('destination', '')):
				group = hives.get(path.partition('\\')[0].casefold())
				if group is not None:
					group.add(path)

	def registryDeleted(self, key, view=0):
		for name in key.values:
			self.recordRegistry('deleteValue', key.path, name, view=view)
		self.recordRegistry('deleteKey', key.path, view=view)

	def registryRenamed(self, oldPath, key, view=0):
		self.recordRegistry('renameKey', oldPath, destination=key.path, view=view)
		nodes = [key]
		while nodes:
			node = nodes.pop()
			before = oldPath + node.path[len(key.path):]
			for name in node.values:
				for op, path in (('renameOut', before), ('renameIn', node.path)):
					canonical = path.split('\\',1)[1] if path.startswith('TxR_') else path
					if RegistryArtifacts.category(canonical, name) == 'persistence' and before.casefold() != node.path.casefold():
						self.recordRegistry(op, path, name, view=view)
			nodes.extend(node.childKeys.values())

	def reportFileTransactions(self):
		registry = getattr(self, 'registry_transactions', {})
		return [row for row in getattr(self, 'file_transactions', ()) if row.get('operations') or row['id'] not in registry]

	def regexIntoMisc(self):
		self.registry_misc= self.registry_misc|set(self.registry_artifacts)

		self.registry_misc = self.registry_misc - self.registry_add_keys
		self.registry_misc = self.registry_misc - self.registry_delete_keys
		self.registry_misc = self.registry_misc - self.registry_edit_keys
		
		self.removeShortDuplicates()

	def removeShortDuplicates(self):
		#removes the short registry paths that the regex picks up if they are duplicates
		for each in self.registry_add_keys:
			if("HKEY_CLASSES_ROOT" in each):
				each = each.split("HKEY_CLASSES_ROOT\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_CURRENT_USER" in each):
				each = each.split("HKEY_CURRENT_USER\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_LOCAL_MACHINE" in each):
				each = each.split("HKEY_LOCAL_MACHINE\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_USERS" in each):
				each = each.split("HKEY_USERS\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_CURRENT_CONFIG" in each):
				each = each.split("HKEY_CURRENT_CONFIG\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass

		for each in self.registry_edit_keys:
			each = each[0]
			if("HKEY_CLASSES_ROOT" in each):
				each = each.split("HKEY_CLASSES_ROOT\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_CURRENT_USER" in each):
				each = each.split("HKEY_CURRENT_USER\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_LOCAL_MACHINE" in each):
				each = each.split("HKEY_LOCAL_MACHINE\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_USERS" in each):
				each = each.split("HKEY_USERS\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_CURRENT_CONFIG" in each):
				each = each.split("HKEY_CURRENT_CONFIG\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass

		for each in self.registry_delete_keys:
			if (type(each) == tuple):
				each = each[0]
			if("HKEY_CLASSES_ROOT" in each):
				each = each.split("HKEY_CLASSES_ROOT\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_CURRENT_USER" in each):
				each = each.split("HKEY_CURRENT_USER\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_LOCAL_MACHINE" in each):
				each = each.split("HKEY_LOCAL_MACHINE\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_USERS" in each):
				each = each.split("HKEY_USERS\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
			if("HKEY_CURRENT_CONFIG" in each):
				each = each.split("HKEY_CURRENT_CONFIG\\")
				try:
					self.registry_misc.discard(each[1])
				except:
					pass
	
	def exePathToCategory(self):
		regex = Artifacts_regex()
		regex.ExeDLL()
		for item in self.path_artifacts:
			self.exe_dll_artifacts.extend(regex.executablePaths(item))

	def removeObjectsFromDLLS(self):
		dllsObject = '<beast.beast.DLLs.emu_helpers.'
		removeSet = set()
		for each in self.exe_dll_artifacts:
			if dllsObject in each:
				removeSet.add(each)
		for each in removeSet:
			self.exe_dll_artifacts.remove(each)

	def removeStructures(self,Regex):
		#go through and find structures
		pathUpdateRemove = set()
		filesUpdateRemove = set()
		exeUpdateRemove = set()
		registryUpdateRemove = set()

		for each in self.path_artifacts:
			if('\', ' in each):
				temp = each.split('\', ')
				for next in temp:
					next = next.strip('\'')
					self.path_artifacts += re.findall(Regex.total_findPaths,next,re.IGNORECASE)
					pathUpdateRemove.add(each)
	
		for each in self.file_artifacts:
			if('\', ' in each):
				temp = each.split('\', ')
				for next in temp:
					next = next.strip('\'')
					self.file_artifacts += re.findall(Regex.find_totalFiles,next,re.IGNORECASE)
					filesUpdateRemove.add(each)

		for each in self.registry_misc:
			if('\', ' in each):
				temp = each.split('\', ')
				for next in temp:
					next = next.strip('\'')
					self.registry_artifacts += re.findall(Regex.total_Registry,next,re.IGNORECASE)
					registryUpdateRemove.add(each)

		for each in self.exe_dll_artifacts:
			if('\', ' in each):
				temp = each.split('\', ')
				for next in temp:
					next = next.strip('\'')
					self.exe_dll_artifacts += re.findall(Regex.find_exe_dll,next,re.IGNORECASE)
					exeUpdateRemove.add(each)


		#update the path artifacts
		for each in pathUpdateRemove:
			self.path_artifacts.remove(each)
		for each in filesUpdateRemove:
			self.file_artifacts.remove(each)
		for each in registryUpdateRemove:
			self.registry_misc.remove(each)
		for each in exeUpdateRemove:
			self.exe_dll_artifacts.remove(each)


		self.removeDuplicates()


	def dupRemoveArtifacts(self,artifact_set):
		#remove the duplicate artifacts that are also tuples
		tempSet = set()
		for item in artifact_set:
			if(type(item) == tuple):
				tempSet.add(item[0])
			else:
				pass
		artifact_set = artifact_set - tempSet
		return artifact_set

############################################################################################
############################			Documentation			############################
############################################################################################
#