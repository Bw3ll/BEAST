import os
import configparser
import sys
import ast
from beast.beast.helper.emu import *
from beast.beast.helper.foundbooleans import foundBooleans
from beast.beast.helper.variable import Variables

from .singleton import Singleton

"""
1. add a commented template file
2. the template can be restored if the user wants it
	any comments will be delted when we write to the file.


"""
# Comments Appear Above the Value


#### NOTE : Oddly, the main has some of these same functions - so be careful - main may supercede what is here.

configComments = {
	"output_dir =": "Directory for writing out the findings of beast.\n#\tif left blank will default to the logs folder in the beast directory.",
	"pushret =": "Finding common shellcode techniques\n#\tOptions:[True,False]",
	"pebpoints =": "Will match that amount of lines to the lines needed to do standard PEB walking\n#\tOPTIONS:[1-5]",
	"shellentry =": "Defines the entry location of the shellcode",
	"self.search_save_bin_file =": "Whether to save the emulated shellcode to a binary file for further analysis\n#\tOptions:[True,False]",
	"print_format_style =": "Reading format for different viewing experiences\n#\tOPTIONS:[left,right]",
	"Run_Offline_Mode =": "Run a PE once in block mode and save its reports without opening the menus.",
	"startup_enabled =": "If set to TRUE, will run beast with this current config and generate output directly.\n# Set to FALSE, allows the use of menus to do operations, along with editing this config.",
	"max_num_of_instr =": "Max number of assembly instructions to emulate.\n# Emulation time will increase with a higher value.",
	"break_infinite_loops =":"Allows the option to break out of infinite loops",
	"iterations_before_break =": "If break_infinit_loops is True, the max amount of iterations before a loop is terminated.",
	"timeless_debugging =": "Write the BEAST instruction trace to emulationLog.txt.",
	"api_console_output =": "Display live WinAPI calls.",
	"execution_diagnostics =": "Collect execution profiling and timing information.",
	"emulation_verbose_mode =": "Show routine loader, CRT initializer, and file-not-found messages on screen.",
	"Supress_Calls_Output =": "Hide the Calls listing on screen. Saved reports keep the call details.",
	"complete_code_coverage =": "Allows for the option to turn on and off Code Coverage.\n# Code Coverage allows beast to save the memory at each compare in the assembly.\n# When one branch from this compare is done emulating, beast will go back and\n# load the memory at the compare and then go down the other branch and continue emulation.",
	"users =": "# These are core system values that must be set for beast emulation.\n# Set the users for the computer, this can include mulitple users, like so\n#\t['Administrator', 'beast_User1', 'beast_User2']",
	"user_name = ": "computer main values [computer name, ip, ...]",
	"computer_name =": "Set the computer name for the emulation.",
	"computer_ip_address =": "Set a custom IPv4 address for the emulation, currently only supports IPv4 address.",
	"timezone =": "Set the timezone\n#\tOPTIONS:[UTC,{add the other options}]",
	"default_registry_value =": "Misc values that are used within emulation.\n#\tThis allows you to set a default value for our registry system.",
	"system_time_since_epoch =": "Milliseconds Since Epoch. A value of 0 equals Current Time",
	"clipboard_data =": "Set some dummy values for the clipboard data in our emulation.",
	"drive_letter =": "These settings are the main drivers for beast's filesystem emulation.\n# Set the drive letter for the file system. Currently only supports one emulated filesystem.",
	"start_directory =": "This will set the current directory value for the shellcode when emulation happens.\n# Please make sure that spelling is correct, otherwise beast's filesystem\n# will create the directory with the spelling you give it.",
	"temp_file_prefix =": "For any temp files the shellcode creates this will be appended to it\n# for easier view in our artifacts section on output.",
	"file_to_read_from =": "These option allows you to use any files that the shellcode would depend on to check for content and then run with.\n#\tTo set options, provide the full path to the file, ex. C:\\Users\\Administrator\\Desktop\\secrets.txt",
	"output_emulated_files =": "If the shellcode writes to a file, and you wish to see the contents as a file. The files will be outputed into the default_dir."
}


class Configuration(metaclass=Singleton):
	def __init__(self, cfgFile = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.cfg')):
		self.cfgFile = cfgFile
		self.comments = True
		
		##[CONFIG]
		self.include_comments_in_this_file = True
		
		##[beast SEARCH]
		self.search_default_outdir = 'current_dir'
		self.search_pushret = True
		self.search_callpop = True
		self.search_fstenv = True
		self.search_syscall = True
		self.search_heaven = True
		self.search_peb = True
		self.search_max_num_of_zeroes = 200
		self.search_imports = True
		self.search_lmodules = True
		self.search_disassembly = True
		self.search_pebpresent = False
		self.search_bit32 = True
		self.search_print_to_screen = True
		self.search_pebpoints = 3
		self.search_max_bytes_forward = 15
		self.search_max_bytes_backward = 10
		self.search_max_lines_forward = 7
		self.search_max_lines_backward = 10
		self.search_shellentry = 0x00
		self.search_save_bin_file = True
		self.search_print_format_style = 'right'
		self.search_max_callpop_distance = 15

		##[beast PATTERNS]
		self.pattern_path_pattern = 10
		self.pattern_lang_code_pattern = 10
		self.pattern_dotted_word_pattern = 10
		self.pattern_variable_pattern = 10

		##[beast STRINGS]
		self.strings_push_stack_strings = True
		self.strings_ascii_strings = True
		self.strings_wide_char_strings = True
		self.strings_minimum_str_length = 7

		##[beast SYSCALLS]
		self.selected_syscalls = ['s80', 'r10', 'd', 'D']

		##[beast STARTUP]
		self.startup_enabled = False
		self.run_offline_mode = False

		##[beast DECRYPT]
		self.decrypt_fast_mode = True
		self.decrypt_find_all = True
		self.decrypt_dist_mode = False
		self.decrypt_cpu_count = 'auto'
		self.decrypt_nodes_file = 'nodes.txt'
		self.decrypt_output_file = True
		self.decrypt_dec_operation_type = ['^', '-']
		self.decrypt_file = 'shellcode.txt'
		self.decrypt_stub_file = 'stub.txt'
		self.decrypt_use_same_file = True
		self.decrypt_stub_entry_point = 0
		self.decrypt_stub_end = -1

		##[beast EMULATION]
		self.emulation_max_num_of_instr = 900000
		self.emulation_verbose_mode = False
		self.emulation_timeless_debugging = False
		self.emulation_break_infinite_loops = True
		self.emulation_iterations_before_break = 5000
		self.timeless_debugging_stack = False
		self.emulation_multiline = True
		self.emulation_print_emulation_result = True
		self.emulation_fast_mode = True
		self.emulation_find_all = True
		self.emulation_dist_mode = False
		self.emulation_cpu_count = 'auto'
		self.emulation_nodes_file = 'nodes.txt'
		self.emulation_output_file = True
		self.emulation_dec_operation_type = ['^', '-']
		self.emulation_decrypt_file = 'shellcode.txt'
		self.emulation_emu_stub_file = 'stub.txt'
		self.emulation_use_same_file = True
		self.emulation_stub_entry_point = 0
		self.emulation_stub_end = -1
		self.emulation_complete_code_coverage = True
		self.emulation_windows_version = 'Windows 10'
		self.emulation_windows_release_osbuild = '2004'
		self.emulation_windows_syscall_code = 'xp1'

		##[beast DISASSEMBLY]
		self.dissassembly_enable_hidden_calls = True
		self.dissassembly_enable_assembly_comments = True
		self.dissassembly_enable_assembly_ascii = True
		self.dissassembly_enable_find_strings = True
		self.dissassembly_ignore_dis_discovery = False
		self.dissassembly_max_disassembly_operands = 8
		self.dissassembly_binary_to_string = 3
		self.dissassembly_shellcode_size_limit = 120
		self.dissassembly_show_disassembly_offsets = True
		self.dissassembly_show_disassembly_opcodes = True
		self.dissassembly_show_disassembly_labels = True

		##[beast EMULATION SIMULATED VALUES]
		self.simulatedValues_current_user = 'Administrator'
		self.simulatedValues_computer_name = 'Desktop-beast'
		self.simulatedValues_computer_ip_address = '192.168.1.111'
		self.simulatedValues_timezone = '+05:00'
		self.simulatedValues_default_registry_value = '(beast Default Value)'
		self.simulatedValues_system_time_since_epoch = 0
		self.simulatedValues_system_uptime_minutes = 300
		self.simulatedValues_clipboard_data = 'https://beast.com/login/#'
		self.simulatedValues_users = ['Administrator']
		self.simulatedValues_drive_letter = 'C:'
		self.simulatedValues_start_directory = 'C:\\Users\\Administrator\\AppData'
		self.simulatedValues_temp_file_prefix = 'beast'
		# self.simulatedValues_file_to_read_from = []
		# self.simulatedValues_output_emulated_files = True
		self.simulatedValues_download_files = False
		self.simulatedValues_adapters = [
			{
                'name': '{F83E3456-1234-5678-abcd-ef123456789a}',
                'friendly': 'Ethernet 1',
                'desc': 'Intel(R) Ethernet Connection',
                # Replaced Hyper-V OUI (00:15:5d) with Intel physical OUI (00:1b:21)
                'mac': [0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc],
                'type': 6,  # IF_TYPE_ETHERNET_CSMACD
                'unicastIps': ['192.168.1.105'],
                'multicastIps': ['224.0.0.1', 'ff02::1'],
                'dnsServers': ['192.168.1.1'],
                'dnsSuffixes': ['corp.internal']
			},
			{
                'name': '{84B12345-6789-abcd-ef12-3456789abcdef}',
                'friendly': 'Loopback Pseudo-Interface 1',
                'desc': 'Software Loopback Interface 1',
                'mac': [],
                'type': 24,  # IF_TYPE_SOFTWARE_LOOPBACK
                'unicastIps': ['127.0.0.1', '::1'],
                'multicastIps': ['224.0.0.1', 'ff02::1'],
                'dnsServers': [],
                'dnsSuffixes': []
			}
		]

		#[COMPLETE CODE COVERAGE CCC]
		self.ccctest = 333
		self.CCC_stack_amount_to_save_for_each_CCC_object = 3333
		self.CCC_write_to_temp_file_slower = False
		self.stop_executing_after_revisiting_previously_traversed_instructions_if_emu_restarted_by_CCC = True
		self.display_non_traversed_code_and_data_as_cyan_in_disassembly_if_CCC_used = True
		self.display_CCC_Debug_info_on_screen = False
		self.includeJmpInCC=False
		self.excludeJmpCallCoverage=False


	def readConf(self):
		conf = configparser.RawConfigParser()
		_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), self.cfgFile)
		conf.read(_path)
		self.config = conf
		self.run_offline_mode = conf.getboolean('beast STARTUP', 'Run_Offline_Mode', fallback=False)
		#initialize the config
		
		
		
		# self.decryptConf(conf)
		self.searchConf(conf)
		# self.disassemblyConf(conf)
		self.emulationConf(conf)
		self.emulationSimValueConf(conf)
		self.stringsConf(conf)
		# self.syscallsConf(conf)
		# self.patternConf(conf)
		# self.startUp(conf)
		return conf
		


	def changeConf(self, *args):

		conf = configparser.RawConfigParser()
		configNames = {'debugwinapi': 'debugWinAPI', 'verbose_coverage_logging': 'verbose_Coverage_Logging', 'supress_calls_output': 'Supress_Calls_Output', 'run_offline_mode': 'Run_Offline_Mode'}
		conf.optionxform = lambda key: configNames.get(key.lower(), key.lower())
		_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), self.cfgFile)
		conf.read(_path)
		self.config = conf
		self.args = args[0]
		section = 'beast EMULATION'
		self.config.remove_option(section, 'api_file_output')
		if 'api_console_output' in self.args:
			self.config.set(section, 'api_console_output', str(self.args['api_console_output']))
		if 'Supress_Calls_Output' in self.args:
			self.config.set(section, 'Supress_Calls_Output', str(self.args['Supress_Calls_Output']))
		if 'verbose_Coverage_Logging' in self.args:
			self.config.set('COMPLETE CODE COVERAGE CCC', 'verbose_Coverage_Logging', str(self.args['verbose_Coverage_Logging']))
		for name in ('enable_check_divide_by_zero', 'enable_process_provenance', 'debugWinAPI', 'execution_diagnostics', 'emulation_verbose_mode', 'save_binary_artifacts', 'capture_memory_artifacts', 'verbose_child_logs', 'prompt_for_dialog_responses'):
			self.config.set('beast EMULATION', name, str(self.args.get(name, self.config.getboolean('beast EMULATION', name, fallback=False))))
		self.config.set('beast EMULATION', 'generic_window_handles', str(self.args.get('generic_window_handles', self.config.getboolean('beast EMULATION', 'generic_window_handles', fallback=True))))

		self.comments = self.config.getboolean("CONFIG","include_comments_in_this_file")

		beast_strings = self.config.items("beast STRINGS")
		beast_search = self.config.items("beast SEARCH")
		beast_syscalls = self.config.items("beast SYSCALLS")
		beast_decoder = self.config.items("beast DECRYPT")
		beast_emulation = self.config.items("beast EMULATION")
		beast_disassembly = self.config.items("beast DISASSEMBLY")
		beast_emuSimValues = self.config.items("beast EMULATION SIMULATED VALUES")
		beast_emuCCC = self.config.items("COMPLETE CODE COVERAGE CCC")


		# print ("\n\n\nbeast_emuCCC", beast_emuCCC)

		for key, val in self.args.items():
			for x in beast_search:
				if key in x:
					self.config["beast SEARCH"][str(key)] = str(val)
			for x in beast_strings:
				if key in x:
					self.config["beast STRINGS"][str(key)] = str(val)
			for x in beast_syscalls:
				if key in x:
					self.config["beast SYSCALLS"][str(key)] = str(val)
			for x in beast_decoder:
				if key in x:
					self.config["beast DECRYPT"][str(key)] = str(val)
			for x in beast_emulation:
				if key in x:
					self.config["beast EMULATION"][str(key)] = str(val)
			for x in beast_disassembly:
				if key in x:
					self.config["beast DISASSEMBLY"][str(key)] = str(val)
			for x in beast_emuSimValues:
				if key in x:
					self.config["beast EMULATION SIMULATED VALUES"][str(key)] = str(val)
			for x in beast_emuCCC:
				# print ("x",x, "key", key)
				if key in x:
					self.config["COMPLETE CODE COVERAGE CCC"][str(key)] = str(val)

			# print("Key: ", key, "Val: ", val)
			# print(vars(self.config))

		# if "pushret" in self.args:
		#     self.config['beast SEARCH']['pushret'] = str(self.args['pushret'])

		# save = self.save()

	def save(self):
		# print("save")
		_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), self.cfgFile)
		with open(_path, "w") as configfile:
			self.config.write(configfile)

		if self.comments: # Adds Comments to Config File
			configLines = open(_path).readlines()
			for k, v in configComments.items():
				for line, index in zip(configLines, range(len(configLines))):
					if k in line:
						if v[0] != '#':
							v = "# " + v + '\n'
						else:
							v = v + '\n'
						configLines.insert(index, v)
						break

			with open(_path, "w") as commentFile:
				commentFile.writelines(configLines)



##############################
#### Set Values from Config
##############################

	def decryptConf(self,conr):
		#update the prining to be put into a log file.
		red,gre,yel,blu,mag,cya,whi,res,res2 = Variables.colors(self= Variables)
		
		self.decrypt_fast_mode = conr.getboolean('beast DECRYPT','fast_mode')
		self.decrypt_find_all = conr.getboolean('beast DECRYPT','find_all')
		self.decrypt_dist_mode = conr.getboolean('beast DECRYPT','dist_mode')
		self.decrypt_output_file = conr.getboolean('beast DECRYPT','output_file')
		try:
			self.decrypt_cpu_count = int(conr['beast DECRYPT']['cpu_count'])
		except:
			self.decrypt_cpu_count = "auto"
		self.decrypt_nodes_file =  conr['beast DECRYPT']['nodes_file']
		if not (os.path.exists(self.decrypt_nodes_file)):
			# print(red +"\n\nConfig file Error:", yel + self.decrypt_nodes_file + res, red + "doesn't exist!" + res)
			pass
		self.decrypt_dec_operation_type = conr['beast DECRYPT']['dec_operation_type']
		try:
			self.decrypt_dec_operation_type = ast.literal_eval(self.decrypt_dec_operation_type)
		except:
			print(yel + "The value of", red + self.decrypt_dec_operation_type, yel + "is not correct or malformed!!"+ res)
			sys.exit()
		self.decrypt_file =  conr['beast DECRYPT']['decrypt_file']
		if not (os.path.exists(self.decrypt_file)):
			# print(red +"\n\nConfig file Error:", yel + self.decrypt_file + res, red + "doesn't exist!" + res)
			pass
		self.decrypt_stub_file =  conr['beast DECRYPT']['stub_file']
		if not (os.path.exists(self.decrypt_stub_file)):
			# print(red +"\n\nConfig file Error:", yel + self.decrypt_stub_file + res, red + "doesn't exist!" + res)
			pass
		self.decrypt_use_same_file = conr.getboolean('beast DECRYPT','use_same_file')
		try:
			self.decrypt_stub_entry_point = int(conr['beast DECRYPT']['stub_entry_point'])
		except:
			self.decrypt_stub_entry_point = int(conr['beast DECRYPT']['stub_entry_point'],16)

		try:
			self.decrypt_stub_end = int(conr['beast DECRYPT']['stub_end'])
		except:
			self.decrypt_stub_end = int(conr['beast DECRYPT']['stub_end'],16)
			
	def searchConf(self,conr):
		vars = Variables()
		
		self.output_dir = conr['beast SEARCH']['output_dir']
		self.search_max_callpop_distance = int(conr['beast SEARCH']['max_callpop_distance'])
		self.search_max_num_of_zeroes = int(conr['beast SEARCH']['max_num_of_zeroes'])
		self.search_pushret= conr.getboolean('beast SEARCH','pushret')
		self.search_callpop= conr.getboolean('beast SEARCH','callpop')
		self.search_fstenv= conr.getboolean('beast SEARCH','fstenv')
		self.search_syscall= conr.getboolean('beast SEARCH','syscall')
		self.search_heaven= conr.getboolean('beast SEARCH','heaven')
		self.search_peb= conr.getboolean('beast SEARCH','peb')
		self.search_save_bin_file = conr.getboolean('beast SEARCH','save_bin_file')
		self.search_disassembly= conr.getboolean('beast SEARCH','disassembly')
		self.search_pebpresent = conr.getboolean('beast SEARCH','pebpresent')
		
		self.search_imports = conr.getboolean('beast SEARCH', 'imports')
		
		if vars.rawHex and not vars.bit32_argparse:
			self.search_bit32 = conr.getboolean('beast SEARCH','bit32')

			if self.search_bit32:
				vars.shellBit = 32
			else:
				vars.shellBit = 64


		self.search_print_to_screen =  conr.getboolean('beast SEARCH','print_to_screen')
		self.search_pebpoints = int(conr['beast SEARCH']['pebpoints'])
		##Follow up:
		#   Why exist. If it can only go up to 4, put that in the config as a comment describing it.
		if self.search_pebpoints > 4:
			self.search_pebpoints=4
		try:
			self.search_shellentry = int(conr['beast SEARCH']['shellEntry'])
		except:
			self.search_shellentry = int(conr['beast SEARCH']['shellEntry'], 16)
		try:
			vars = Variables()
			em = vars.emu
			em.entryOffset = self.search_shellentry
		except Exception as e:

			print ("Config error: emu object not initialized.")
			print (e)
			print(traceback.format_exc())
		try:
			self.search_max_bytes_forward = int(conr['beast SEARCH']['max_bytes_forward'])
		except:
			self.search_max_bytes_forward = int(conr['beast SEARCH']['max_bytes_forward'],16)

		try:
			self.search_max_bytes_backward = int(conr['beast SEARCH']['max_lines_backward'])
		except:
			self.search_max_bytes_backward = int(conr['beast SEARCH']['max_lines_backward'],16)

		try:
			self.search_max_lines_forward = int(conr['beast SEARCH']['max_lines_forward'])
		except:
			self.search_max_lines_forward = int(conr['beast SEARCH']['max_lines_forward'],16)

		try:
			self.search_max_lines_backward = int(conr['beast SEARCH']['max_lines_backward'])
		except:
			self.search_max_lines_backward = int(conr['beast SEARCH']['max_lines_backward'],16)

		self.search_print_format_style = conr['beast SEARCH']['print_format_style']           
			
	def disassemblyConf(self,conr):
		self.dissassembly_enable_hidden_calls = conr.getboolean('beast DISASSEMBLY','enable_hidden_calls')
		self.dissassembly_enable_assembly_comments = conr.getboolean('beast DISASSEMBLY','enable_assembly_comments')
		self.dissassembly_enable_assembly_ascii = conr.getboolean('beast DISASSEMBLY','enable_assembly_ascii')
		self.dissassembly_enable_find_strings = conr.getboolean('beast DISASSEMBLY','enable_find_strings')
		self.dissassembly_ignore_dis_discovery = conr.getboolean('beast DISASSEMBLY','ignore_dis_discovery')
		self.dissassembly_max_disassembly_operands = int(conr['beast DISASSEMBLY']['max_disassembly_operands'])
		self.dissassembly_binary_to_string = int(conr['beast DISASSEMBLY']['binary_to_string'])
		self.dissassembly_shellcode_size_limit = int(conr['beast DISASSEMBLY']['shellcode_size_limit'])
		self.dissassembly_show_disassembly_offsets = conr.getboolean('beast DISASSEMBLY','show_disassembly_offsets')
		self.dissassembly_show_disassembly_opcodes = conr.getboolean('beast DISASSEMBLY','show_disassembly_opcodes')
		self.dissassembly_show_disassembly_labels = conr.getboolean('beast DISASSEMBLY','show_disassembly_labels')        

		#init shellsize
		var = Variables()
		var.shellSizeLimit = self.dissassembly_shellcode_size_limit
		
		#init the mbool Dict with values from config
		mBool = var.mBool
		o_shell = var.shOrg
		print ("o_shell", o_shell)
		print ("mBool", mBool, "len", len(mBool))
		print ("self.dissassembly_enable_hidden_calls", self.dissassembly_enable_hidden_calls)
		# mBool[o_shell].bDoFindHiddenCalls = self.dissassembly_enable_hidden_calls
		mBool[o_shell].bDoEnableComments = self.dissassembly_enable_hidden_calls
		mBool[o_shell].bDoShowAscii = self.dissassembly_enable_hidden_calls
		mBool[o_shell].bDoFindStrings = self.dissassembly_enable_hidden_calls
		mBool[o_shell].ignoreDisDiscovery = self.dissassembly_enable_hidden_calls
		mBool[o_shell].maxOpDisplay = self.dissassembly_enable_hidden_calls
		mBool[o_shell].btsV = self.dissassembly_enable_hidden_calls
		mBool[o_shell].bDoShowOffsets = self.dissassembly_enable_hidden_calls
		mBool[o_shell].bDoShowOpcodes = self.dissassembly_enable_hidden_calls
		mBool[o_shell].bDoShowLabels = self.dissassembly_enable_hidden_calls
		
	def emulationConf(self,conr):

		self.emulation_print_emulation_result = conr.getboolean('beast EMULATION', 'print_emulation_result')
		self.emulation_multiline = conr.getboolean('beast EMULATION', 'emulation_multiline')
		self.emulation_max_num_of_instr = int(conr['beast EMULATION']['max_num_of_instr'])
		self.emulation_iterations_before_break = int(conr['beast EMULATION']['iterations_before_break'])
		self.emulation_break_infinite_loops = conr.getboolean('beast EMULATION', 'break_infinite_loops')
		self.emulation_verbose_mode = conr.getboolean('beast EMULATION', 'emulation_verbose_mode', fallback=False)
		self.emulation_timeless_debugging = conr.getboolean('beast EMULATION', 'timeless_debugging')
		self.emulation_complete_code_coverage = conr.getboolean('beast EMULATION',"complete_code_coverage")

		self.emulation_windows_version = conr['beast EMULATION']['windows_version']
		self.emulation_windows_release_osbuild = conr['beast EMULATION']['windows_release_osbuild']
		self.emulation_windows_syscall_code = conr['beast EMULATION']['windows_syscall_code']      
		
		self.timeless_debugging_stack = conr.getboolean('beast EMULATION','timeless_debugging_stack')

		#set the default values for the emulation object.
		emuObj = emulationOptions()
		emuObj.maxEmuInstr = self.emulation_max_num_of_instr
		emuObj.numOfInter = self.emulation_iterations_before_break
		emuObj.breakLoop = self.emulation_break_infinite_loops
		emuObj.verbose = self.emulation_timeless_debugging
		
		em = EMU()
		em.verbose = emuObj.verbose
		from .helper.systemevents import GuestTimeZone
		em.timer.clockState.guestZone = GuestTimeZone.resolve(conr.get('beast EMULATION SIMULATED VALUES', 'timezone', fallback='UTC'))
		em.enableCheckDivideByZero = conr.getboolean('beast EMULATION', 'enable_check_divide_by_zero', fallback=False)
		em.enableProcessProvenance = conr.getboolean('beast EMULATION', 'enable_process_provenance', fallback=False)
		em.executionDiagnostics = conr.getboolean('beast EMULATION', 'execution_diagnostics', fallback=False)
		em.debugWinAPI = conr.getboolean('beast EMULATION', 'debugWinAPI', fallback=False)
		em.saveBinaryArtifacts = conr.getboolean('beast EMULATION', 'save_binary_artifacts', fallback=False)
		em.captureMemoryArtifacts = conr.getboolean('beast EMULATION', 'capture_memory_artifacts', fallback=False)
		em.verboseChildLogs = conr.getboolean('beast EMULATION', 'verbose_child_logs', fallback=False)
		em.promptForDialogResponses = conr.getboolean('beast EMULATION', 'prompt_for_dialog_responses', fallback=False)
		em.genericWindowHandles = conr.getboolean('beast EMULATION', 'generic_window_handles', fallback=True)
		self.apiTraceConf(conr, em)
		em.blockCacheLimit = conr.getint('beast EMULATION', 'block_cache_limit', fallback=200000)
		if em.blockCacheLimit < 1:
			raise ValueError('block_cache_limit must be a positive integer')
		em.maxCounter = self.emulation_max_num_of_instr
		em.maxCoverageInstr = conr.getint('beast EMULATION', 'max_coverage_instr', fallback=0)
		if em.maxCoverageInstr < 0:
			raise ValueError('max_coverage_instr must be zero or a positive integer')
		em.maxLoop = self.emulation_iterations_before_break
		em.breakOutOfLoops = self.emulation_break_infinite_loops
		em.loopBreakHotkey = conr.getboolean('beast EMULATION', 'loop_break_hotkey', fallback=False)
		em.resetLoopBreakHotkey()
		em.codeCoverage = self.emulation_complete_code_coverage
		em.winVersion = self.emulation_windows_version
		em.winSP = self.emulation_windows_release_osbuild
		em.timeless_debugging_stack = self.timeless_debugging_stack
		# print ("em.timeless_debugging_stack", em.timeless_debugging_stack)
		# input()
		
		#set misc
		var = Variables()
		var.emulation_multiline = self.emulation_multiline


	def emulationSimValueConf(self,conr):

		self.simulatedValues_current_user = conr['beast EMULATION SIMULATED VALUES']['current_user']
		self.simulatedValues_computer_name = conr['beast EMULATION SIMULATED VALUES']['computer_name']
		from .DLLs.emu_helpers.sim_values import emuSimVals
		emuSimVals.computer_name = self.simulatedValues_computer_name
		self.simulatedValues_temp_file_prefix = conr['beast EMULATION SIMULATED VALUES']['temp_file_prefix']
		self.simulatedValues_default_registry_value = conr['beast EMULATION SIMULATED VALUES']['default_registry_value']
		self.simulatedValues_computer_ip_address = conr['beast EMULATION SIMULATED VALUES']['computer_ip_address']
		self.simulatedValues_timezone = conr['beast EMULATION SIMULATED VALUES']['timezone']
		self.simulatedValues_system_time_since_epoch = int(conr['beast EMULATION SIMULATED VALUES']['system_time_since_epoch'])
		self.simulatedValues_system_uptime_minutes = int(conr['beast EMULATION SIMULATED VALUES']['system_uptime_minutes'])
		self.simulatedValues_clipboard_data = conr['beast EMULATION SIMULATED VALUES']['clipboard_data']
		self.simulatedValues_users = ast.literal_eval(conr['beast EMULATION SIMULATED VALUES']['users'])
		self.simulatedValues_drive_letter = conr['beast EMULATION SIMULATED VALUES']['drive_letter']
		self.simulatedValues_start_directory = conr['beast EMULATION SIMULATED VALUES']['start_directory']  
		self.simulatedValues_download_files = conr['beast EMULATION SIMULATED VALUES']['file_download']
		# print("sim values", self.simulatedValues_download_files)

		self.simulatedValues_adapters = ast.literal_eval(conr['beast EMULATION SIMULATED VALUES']['adapters'])

	def apiTraceConf(self, conr, em):
		section = 'beast EMULATION'
		defaults = {'api_console_output': 'true', 'Supress_Calls_Output': 'false', 'api_suppress_repeats': 'true', 'api_pattern_max_length': '5', 'api_repeat_limit': '10', 'api_repeat_interval': '200', 'api_limit_100_calls': 'true', 'noisy_api_limit_val': '100'}
		for name, value in defaults.items():
			if not conr.has_option(section, name):
				conr.set(section, name, value)
		noisyLimit = conr.getint(section, 'noisy_api_limit_val')
		if noisyLimit < 0:
			raise ValueError('noisy_api_limit_val must be zero or greater')
		maximum = conr.getint(section, 'api_pattern_max_length')
		limit = conr.getint(section, 'api_repeat_limit')
		interval = conr.getint(section, 'api_repeat_interval')
		if not 1 <= maximum <= 64:
			raise ValueError('api_pattern_max_length must be between 1 and 64')
		if limit < 1 or interval < 1:
			raise ValueError('api_repeat_limit and api_repeat_interval must be positive')
		em.apiTraceSettings = {'console': conr.getboolean(section, 'api_console_output'), 'suppressCallsOutput': conr.getboolean(section, 'Supress_Calls_Output'), 'suppress': conr.getboolean(section, 'api_suppress_repeats'), 'maximum': maximum, 'limit': limit, 'interval': interval, 'limit100Calls': conr.getboolean(section, 'api_limit_100_calls'), 'noisyLimit': noisyLimit}
		em.apiTraceSettings['recordGateAddresses'] = conr.getboolean(section, 'record_heavens_gate_addresses', fallback=False)
		em.apiTraceSettings['recordGateCalls'] = conr.getboolean(section, 'record_heavens_gate_calls', fallback=False)
		self.api_console_output = em.apiTraceSettings['console']
		self.api_suppress_repeats = em.apiTraceSettings['suppress']
		self.api_pattern_max_length = maximum
		self.api_repeat_limit = limit
		self.api_repeat_interval = interval
		trace = getattr(em, 'apiTrace', None)
		if trace is not None:
			trace.finish()
			em.apiTrace = None

	def stringsConf(self,conr):
		# global bPushStackStrings
		# global bWideCharStrings
		# global bAsciiStrings
		# global minStrLen

		self.strings_push_stack_strings =  conr.getboolean('beast STRINGS','push_stack_strings')
		self.strings_ascii_strings =  conr.getboolean('beast STRINGS','ascii_strings')
		self.strings_wide_char_strings =  conr.getboolean('beast STRINGS','wide_char_strings')
		self.strings_minimum_str_length = int(conr['beast STRINGS']['minimum_str_length'])
			
	def syscallsConf(self,conr):

		# global syscallSelection
		
		# initSysCallSelect()

		
		# try:
		#     list_of_syscalls = ast.literal_eval(list_of_syscalls)
		#     if(type(list_of_syscalls) != list):
		#         print("Error:", list_of_syscalls, "<-- this should be a list.")

		# except:
		#     print(yel + "The value of", red + list_of_syscalls, yel + "is not correct or malformed!!"+ res)
		#     sys.exit()

		# for selected in list_of_syscalls:
		#     for osv in syscallSelection:
		#         if osv.code == selected:
		#             osv.toggle = True
		self.selected_syscalls = str(conr['beast SYSCALLS']['selected_syscalls'])

	def patternConf(self,conr):
		# global patt 
		# patt.setPatterns(int(conr['beast PATTERNS']['path_pattern']))
		self.pattern_path_pattern = int(conr['beast PATTERNS']['path_pattern'])
		self.pattern_lang_code_pattern = int(conr['beast PATTERNS']['lang_code_pattern'])
		self.pattern_dotted_word_pattern = int(conr['beast PATTERNS']['dotted_word_pattern'])
		self.pattern_variable_pattern = int(conr['beast PATTERNS']['variable_pattern'])
		
	def startUp(self,conr):
		self.startup_enabled = conr.getboolean('beast STARTUP','startup_enabled')
		
		
		
		
		
		
		
		