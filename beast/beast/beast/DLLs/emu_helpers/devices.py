from __future__ import annotations # Allows forward type references
from ctypes import *
from .structures import *
from ...helper.structHelpers import *
from ..emu_helpers.reverseLookUps import *

DEVPKEY_DevQuery_ObjectType                                = DEVPROPKEY.define(0x13673F42, 0xA3D6, 0x49F6, 0xB4, 0xDA, 0xAE, 0x46, 0xE0, 0xC5, 0x23, 0x7C, 2)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_DeviceClass_Characteristics                        = DEVPROPKEY.define(0x4321918B, 0xF69E, 0x470D, 0xA5, 0xDE, 0x4D, 0x88, 0xC7, 0x5A, 0xD2, 0x4B, 29)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_DeviceClass_ClassCoInstallers                      = DEVPROPKEY.define(0x713D1703, 0xA2E2, 0x49F5, 0x92, 0x14, 0x56, 0x47, 0x2E, 0xF3, 0xDA, 0x5C, 2)     # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceClass_ClassInstaller                         = DEVPROPKEY.define(0x259ABFFC, 0x50A7, 0x47CE, 0xAF, 0x8,  0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66, 5)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceClass_ClassName                              = DEVPROPKEY.define(0x259ABFFC, 0x50A7, 0x47CE, 0xAF, 0x8,  0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66, 3)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceClass_DHPRebalanceOptOut                     = DEVPROPKEY.define(0xD14D3EF3, 0x66CF, 0x4BA2, 0x9D, 0x38, 0x0D, 0xDB, 0x37, 0xAB, 0x47, 0x01, 2)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceClass_DefaultService                         = DEVPROPKEY.define(0x259ABFFC, 0x50A7, 0x47CE, 0xAF, 0x8,  0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66, 11)    # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceClass_DevType                                = DEVPROPKEY.define(0x4321918B, 0xF69E, 0x470D, 0xA5, 0xDE, 0x4D, 0x88, 0xC7, 0x5A, 0xD2, 0x4B, 27)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_DeviceClass_Exclusive                              = DEVPROPKEY.define(0x4321918B, 0xF69E, 0x470D, 0xA5, 0xDE, 0x4D, 0x88, 0xC7, 0x5A, 0xD2, 0x4B, 28)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceClass_Icon                                   = DEVPROPKEY.define(0x259ABFFC, 0x50A7, 0x47CE, 0xAF, 0x8,  0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66, 4)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceClass_IconPath                               = DEVPROPKEY.define(0x259ABFFC, 0x50A7, 0x47CE, 0xAF, 0x8,  0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66, 12)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceClass_LowerFilters                           = DEVPROPKEY.define(0x4321918B, 0xF69E, 0x470D, 0xA5, 0xDE, 0x4D, 0x88, 0xC7, 0x5A, 0xD2, 0x4B, 20)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceClass_Name                                   = DEVPROPKEY.define(0x259ABFFC, 0x50A7, 0x47CE, 0xAF, 0x8,  0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66, 2)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceClass_NoDisplayClass                         = DEVPROPKEY.define(0x259ABFFC, 0x50A7, 0x47CE, 0xAF, 0x8,  0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66, 8)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceClass_NoInstallClass                         = DEVPROPKEY.define(0x259ABFFC, 0x50A7, 0x47CE, 0xAF, 0x8,  0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66, 7)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceClass_NoUseClass                             = DEVPROPKEY.define(0x259ABFFC, 0x50A7, 0x47CE, 0xAF, 0x8,  0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66, 10)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceClass_PropPageProvider                       = DEVPROPKEY.define(0x259ABFFC, 0x50A7, 0x47CE, 0xAF, 0x8,  0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66, 6)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceClass_Security                               = DEVPROPKEY.define(0x4321918B, 0xF69E, 0x470D, 0xA5, 0xDE, 0x4D, 0x88, 0xC7, 0x5A, 0xD2, 0x4B, 25)    # DEVPROP_TYPE_SECURITY_DESCRIPTOR        
DEVPKEY_DeviceClass_SecuritySDS                            = DEVPROPKEY.define(0x4321918B, 0xF69E, 0x470D, 0xA5, 0xDE, 0x4D, 0x88, 0xC7, 0x5A, 0xD2, 0x4B, 26)    # DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING 
DEVPKEY_DeviceClass_SilentInstall                          = DEVPROPKEY.define(0x259ABFFC, 0x50A7, 0x47CE, 0xAF, 0x8,  0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66, 9)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceClass_UpperFilters                           = DEVPROPKEY.define(0x4321918B, 0xF69E, 0x470D, 0xA5, 0xDE, 0x4D, 0x88, 0xC7, 0x5A, 0xD2, 0x4B, 19)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceContainer_Address                            = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 51)    # DEVPROP_TYPE_STRING                     DEVPROP_TYPE_STRING_LIST 
DEVPKEY_DeviceContainer_AlwaysShowDeviceAsConnected        = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 101)   # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_AssociationArray                   = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 80)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceContainer_BaselineExperienceId               = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 78)    # DEVPROP_TYPE_GUID                       
DEVPKEY_DeviceContainer_Category                           = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 90)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceContainer_CategoryGroup_Desc                 = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 94)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceContainer_CategoryGroup_Icon                 = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 95)    # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_Category_Desc_Plural               = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 92)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceContainer_Category_Desc_Singular             = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 91)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceContainer_Category_Icon                      = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 93)    # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_ConfigFlags                        = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 105)   # DEVPROP_TYPE_UINT32                     
DEVPKEY_DeviceContainer_CustomPrivilegedPackageFamilyNames = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 107)   # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceContainer_DeviceDescription1                 = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 81)    # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_DeviceDescription2                 = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 82)    # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_DeviceFunctionSubRank              = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 100)   # DEVPROP_TYPE_UINT32                     
DEVPKEY_DeviceContainer_DiscoveryMethod                    = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 52)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceContainer_ExperienceId                       = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 89)    # DEVPROP_TYPE_GUID                       
DEVPKEY_DeviceContainer_FriendlyName                       = DEVPROPKEY.define(0x656A3BB3, 0xECC0, 0x43FD, 0x84, 0x77, 0x4A, 0xE0, 0x40, 0x4A, 0x96, 0xCD, 12288) # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_HasProblem                         = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 83)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_Icon                               = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 57)    # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_InstallInProgress                  = DEVPROPKEY.define(0x83DA6326, 0x97A6, 0x4088, 0x94, 0x53, 0xA1, 0x92, 0x3F, 0x57, 0x3B, 0x29, 9)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsAuthenticated                    = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 54)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsConnected                        = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 55)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsDefaultDevice                    = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 86)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsDeviceUniquelyIdentifiable       = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 79)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsEncrypted                        = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 53)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsLocalMachine                     = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 70)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsMetadataSearchInProgress         = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 72)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsNetworkDevice                    = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 85)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsNotInterestingForDisplay         = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 74)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsPaired                           = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 56)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsRebootRequired                   = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 108)   # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsSharedDevice                     = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 84)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_IsShowInDisconnectedState          = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 68)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_Last_Connected                     = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 67)    # DEVPROP_TYPE_FILETIME                   
DEVPKEY_DeviceContainer_Last_Seen                          = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 66)    # DEVPROP_TYPE_FILETIME                   
DEVPKEY_DeviceContainer_LaunchDeviceStageFromExplorer      = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 77)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_LaunchDeviceStageOnDeviceConnect   = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 76)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_Manufacturer                       = DEVPROPKEY.define(0x656A3BB3, 0xECC0, 0x43FD, 0x84, 0x77, 0x4A, 0xE0, 0x40, 0x4A, 0x96, 0xCD, 8192)  # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_MetadataCabinet                    = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 87)    # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_MetadataChecksum                   = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 73)    # DEVPROP_TYPE_BINARY                     
DEVPKEY_DeviceContainer_MetadataPath                       = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 71)    # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_ModelName                          = DEVPROPKEY.define(0x656A3BB3, 0xECC0, 0x43FD, 0x84, 0x77, 0x4A, 0xE0, 0x40, 0x4A, 0x96, 0xCD, 8194)  # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_ModelNumber                        = DEVPROPKEY.define(0x656A3BB3, 0xECC0, 0x43FD, 0x84, 0x77, 0x4A, 0xE0, 0x40, 0x4A, 0x96, 0xCD, 8195)  # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_PrimaryCategory                    = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 97)    # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceContainer_PrivilegedPackageFamilyNames       = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 106)   # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DeviceContainer_RequiresPairingElevation           = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 88)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_RequiresUninstallElevation         = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 99)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_UnpairUninstall                    = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 98)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceContainer_Version                            = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 65)    # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceInterfaceClass_DefaultInterface              = DEVPROPKEY.define(0x14C83A99, 0x0B3F, 0x44B7, 0xBE, 0x4C, 0xA1, 0x78, 0xD3, 0x99, 0x05, 0x64, 2)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceInterfaceClass_Name                          = DEVPROPKEY.define(0x14C83A99, 0x0B3F, 0x44B7, 0xBE, 0x4C, 0xA1, 0x78, 0xD3, 0x99, 0x05, 0x64, 3)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceInterface_ClassGuid                          = DEVPROPKEY.define(0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 4)     # DEVPROP_TYPE_GUID                       
DEVPKEY_DeviceInterface_Enabled                            = DEVPROPKEY.define(0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 3)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceInterface_FriendlyName                       = DEVPROPKEY.define(0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 2)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceInterface_HID_BackgroundAccess               = DEVPROPKEY.define(0xCBF38310, 0x4A17, 0x4310, 0xA1, 0xEB, 0x24, 0x7F, 0xB,  0x67, 0x59, 0x3B, 8)     
DEVPKEY_DeviceInterface_HID_IsReadOnly                     = DEVPROPKEY.define(0xCBF38310, 0x4A17, 0x4310, 0xA1, 0xEB, 0x24, 0x7F, 0xB,  0x67, 0x59, 0x3B, 4)     
DEVPKEY_DeviceInterface_HID_ProductId                      = DEVPROPKEY.define(0xCBF38310, 0x4A17, 0x4310, 0xA1, 0xEB, 0x24, 0x7F, 0xB,  0x67, 0x59, 0x3B, 6)     
DEVPKEY_DeviceInterface_HID_UsageId                        = DEVPROPKEY.define(0xCBF38310, 0x4A17, 0x4310, 0xA1, 0xEB, 0x24, 0x7F, 0xB,  0x67, 0x59, 0x3B, 3)     
DEVPKEY_DeviceInterface_HID_UsagePage                      = DEVPROPKEY.define(0xCBF38310, 0x4A17, 0x4310, 0xA1, 0xEB, 0x24, 0x7F, 0xB,  0x67, 0x59, 0x3B, 2)     
DEVPKEY_DeviceInterface_HID_VendorId                       = DEVPROPKEY.define(0xCBF38310, 0x4A17, 0x4310, 0xA1, 0xEB, 0x24, 0x7F, 0xB,  0x67, 0x59, 0x3B, 5)     
DEVPKEY_DeviceInterface_HID_VersionNumber                  = DEVPROPKEY.define(0xCBF38310, 0x4A17, 0x4310, 0xA1, 0xEB, 0x24, 0x7F, 0xB,  0x67, 0x59, 0x3B, 7)     
DEVPKEY_DeviceInterface_ReferenceString                    = DEVPROPKEY.define(0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 5)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceInterface_Restricted                         = DEVPROPKEY.define(0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 6)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_DeviceInterface_SchematicName                      = DEVPROPKEY.define(0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 9)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DeviceInterface_UnrestrictedAppCapabilities        = DEVPROPKEY.define(0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 8)     # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_AdditionalSoftwareRequested                 = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 19)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_Address                                     = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 30)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_BaseContainerId                             = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 38)    # DEVPROP_TYPE_GUID                       
DEVPKEY_Device_BiosDeviceName                              = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 10)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_BusNumber                                   = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 23)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_BusRelations                                = DEVPROPKEY.define(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 7)     # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_BusReportedDeviceDesc                       = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 4)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_BusTypeGuid                                 = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 21)    # DEVPROP_TYPE_GUID                       
DEVPKEY_Device_Capabilities                                = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 17)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_Characteristics                             = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 29)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_Children                                    = DEVPROPKEY.define(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 9)     # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_Class                                       = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 9)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_ClassGuid                                   = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 10)    # DEVPROP_TYPE_GUID                       
DEVPKEY_Device_CompatibleIds                               = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 4)     # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_ConfigFlags                                 = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 12)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_ConfigurationId                             = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 7)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_ContainerId                                 = DEVPROPKEY.define(0x8C7ED206, 0x3F8A, 0x4827, 0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xFC, 0x6C, 2)     # DEVPROP_TYPE_GUID                       
DEVPKEY_Device_DHP_Rebalance_Policy                        = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 2)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_DebuggerSafe                                = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 12)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_DependencyDependents                        = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 21)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_DependencyProviders                         = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 20)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_DevNodeStatus                               = DEVPROPKEY.define(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 2)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_DevType                                     = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 27)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_DeviceDesc                                  = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 2)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_Driver                                      = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 11)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_DriverCoInstallers                          = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 11)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_DriverDate                                  = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 2)     # DEVPROP_TYPE_FILETIME                   
DEVPKEY_Device_DriverDesc                                  = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 4)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_DriverInfPath                               = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 5)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_DriverInfSection                            = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 6)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_DriverInfSectionExt                         = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 7)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_DriverLogoLevel                             = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 15)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_DriverProblemDesc                           = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 11)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_DriverPropPageProvider                      = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 10)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_DriverProvider                              = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 9)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_DriverRank                                  = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 14)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_DriverVersion                               = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 3)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_EjectionRelations                           = DEVPROPKEY.define(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 4)     # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_EnumeratorName                              = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 24)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_Exclusive                                   = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 28)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_ExtendedAddress                             = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 23)    # DEVPROP_TYPE_UINT64                     
DEVPKEY_Device_ExtendedConfigurationIds                    = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 15)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_FirmwareDate                                = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 17)    # DEVPROP_TYPE_FILETIME                   
DEVPKEY_Device_FirmwareRevision                            = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 19)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_FirmwareVersion                             = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 18)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_FirstInstallDate                            = DEVPROPKEY.define(0x83DA6326, 0x97A6, 0x4088, 0x94, 0x53, 0xA1, 0x92, 0x3F, 0x57, 0x3B, 0x29, 101)   # DEVPROP_TYPE_FILETIME                   
DEVPKEY_Device_FriendlyName                                = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 14)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_FriendlyNameAttributes                      = DEVPROPKEY.define(0x80D81EA6, 0x7473, 0x4B0C, 0x82, 0x16, 0xEF, 0xC1, 0x1A, 0x2C, 0x4C, 0x8B, 3)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_GenericDriverInstalled                      = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 18)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_HardwareIds                                 = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 3)     # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_HasProblem                                  = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 6)     # DEVPROP_TYPE_BOOL                       
DEVPKEY_Device_InLocalMachineContainer                     = DEVPROPKEY.define(0x8C7ED206, 0x3F8A, 0x4827, 0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xFC, 0x6C, 4)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_InstallDate                                 = DEVPROPKEY.define(0x83DA6326, 0x97A6, 0x4088, 0x94, 0x53, 0xA1, 0x92, 0x3F, 0x57, 0x3B, 0x29, 100)   # DEVPROP_TYPE_FILETIME                   
DEVPKEY_Device_InstallState                                = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 36)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_InstanceId                                  = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 256)   # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_IsAssociateableByUserAction                 = DEVPROPKEY.define(0x80D81EA6, 0x7473, 0x4B0C, 0x82, 0x16, 0xEF, 0xC1, 0x1A, 0x2C, 0x4C, 0x8B, 7)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_IsPresent                                   = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 5)     # DEVPROP_TYPE_BOOL                       
DEVPKEY_Device_IsRebootRequired                            = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 16)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_LastArrivalDate                             = DEVPROPKEY.define(0x83DA6326, 0x97A6, 0x4088, 0x94, 0x53, 0xA1, 0x92, 0x3F, 0x57, 0x3B, 0x29, 102)   # DEVPROP_TYPE_FILETIME                   
DEVPKEY_Device_LastRemovalDate                             = DEVPROPKEY.define(0x83DA6326, 0x97A6, 0x4088, 0x94, 0x53, 0xA1, 0x92, 0x3F, 0x57, 0x3B, 0x29, 103)   # DEVPROP_TYPE_FILETIME                   
DEVPKEY_Device_Legacy                                      = DEVPROPKEY.define(0x80497100, 0x8C73, 0x48B9, 0xAA, 0xD9, 0xCE, 0x38, 0x7E, 0x19, 0xC5, 0x6E, 3)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_LegacyBusType                               = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 22)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_LocationInfo                                = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 15)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_LocationPaths                               = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 37)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_LowerFilters                                = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 20)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_Manufacturer                                = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 13)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_ManufacturerAttributes                      = DEVPROPKEY.define(0x80D81EA6, 0x7473, 0x4B0C, 0x82, 0x16, 0xEF, 0xC1, 0x1A, 0x2C, 0x4C, 0x8B, 4)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_MatchingDeviceId                            = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 8)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_Model                                       = DEVPROPKEY.define(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 39)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_ModelId                                     = DEVPROPKEY.define(0x80D81EA6, 0x7473, 0x4B0C, 0x82, 0x16, 0xEF, 0xC1, 0x1A, 0x2C, 0x4C, 0x8B, 2)     # DEVPROP_TYPE_GUID                       
DEVPKEY_Device_NoConnectSound                              = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 17)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_Numa_Node                                   = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 3)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_Numa_Proximity_Domain                       = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 1)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_PDOName                                     = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 16)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_Parent                                      = DEVPROPKEY.define(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 8)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_PhysicalDeviceLocation                      = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 9)     # DEVPROP_TYPE_BINARY                     
DEVPKEY_Device_PostInstallInProgress                       = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 13)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_PowerData                                   = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 32)    # DEVPROP_TYPE_BINARY                     
DEVPKEY_Device_PowerRelations                              = DEVPROPKEY.define(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 6)     # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_PresenceNotForDevice                        = DEVPROPKEY.define(0x80D81EA6, 0x7473, 0x4B0C, 0x82, 0x16, 0xEF, 0xC1, 0x1A, 0x2C, 0x4C, 0x8B, 5)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_ProblemCode                                 = DEVPROPKEY.define(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 3)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_ProblemStatus                               = DEVPROPKEY.define(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 12)    # DEVPROP_TYPE_NTSTATUS                   
DEVPKEY_Device_RemovalPolicy                               = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 33)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_RemovalPolicyDefault                        = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 34)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_RemovalPolicyOverride                       = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 35)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_RemovalRelations                            = DEVPROPKEY.define(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 5)     # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_Reported                                    = DEVPROPKEY.define(0x80497100, 0x8C73, 0x48B9, 0xAA, 0xD9, 0xCE, 0x38, 0x7E, 0x19, 0xC5, 0x6E, 2)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_ReportedDeviceIdsHash                       = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 8)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_ResourcePickerExceptions                    = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 13)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_ResourcePickerTags                          = DEVPROPKEY.define(0xA8B865DD, 0x2E3D, 0x4094, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0xC,  0x75, 0xD6, 12)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_SafeRemovalRequired                         = DEVPROPKEY.define(0xAFD97640, 0x86A3, 0x4210, 0xB6, 0x7C, 0x28, 0x9C, 0x41, 0xAA, 0xBE, 0x55, 2)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_SafeRemovalRequiredOverride                 = DEVPROPKEY.define(0xAFD97640, 0x86A3, 0x4210, 0xB6, 0x7C, 0x28, 0x9C, 0x41, 0xAA, 0xBE, 0x55, 3)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_Security                                    = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 25)    # DEVPROP_TYPE_SECURITY_DESCRIPTOR        
DEVPKEY_Device_SecuritySDS                                 = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 26)    # DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING 
DEVPKEY_Device_Service                                     = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 6)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_SessionId                                   = DEVPROPKEY.define(0x83DA6326, 0x97A6, 0x4088, 0x94, 0x53, 0xA1, 0x92, 0x3F, 0x57, 0x3B, 0x29, 6)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_ShowInUninstallUI                           = DEVPROPKEY.define(0x80D81EA6, 0x7473, 0x4B0C, 0x82, 0x16, 0xEF, 0xC1, 0x1A, 0x2C, 0x4C, 0x8B, 8)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_Siblings                                    = DEVPROPKEY.define(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 10)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_SignalStrength                              = DEVPROPKEY.define(0x80D81EA6, 0x7473, 0x4B0C, 0x82, 0x16, 0xEF, 0xC1, 0x1A, 0x2C, 0x4C, 0x8B, 6)     # DEVPROP_TYPE_INT32                      
DEVPKEY_Device_SoftRestartSupported                        = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 22)    # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Device_Stack                                       = DEVPROPKEY.define(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 14)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_TransportRelations                          = DEVPROPKEY.define(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 11)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_Device_UINumber                                    = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 18)    # DEVPROP_TYPE_UINT32                     
DEVPKEY_Device_UINumberDescFormat                          = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 31)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Device_UpperFilters                                = DEVPROPKEY.define(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 19)    # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DrvPkg_BrandingIcon                                = DEVPROPKEY.define(0xCF73BB51, 0x3ABF, 0x44A2, 0x85, 0xE0, 0x9A, 0x3D, 0xC7, 0xA1, 0x21, 0x32, 7)     # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DrvPkg_DetailedDescription                         = DEVPROPKEY.define(0xCF73BB51, 0x3ABF, 0x44A2, 0x85, 0xE0, 0x9A, 0x3D, 0xC7, 0xA1, 0x21, 0x32, 4)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DrvPkg_DocumentationLink                           = DEVPROPKEY.define(0xCF73BB51, 0x3ABF, 0x44A2, 0x85, 0xE0, 0x9A, 0x3D, 0xC7, 0xA1, 0x21, 0x32, 5)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DrvPkg_Icon                                        = DEVPROPKEY.define(0xCF73BB51, 0x3ABF, 0x44A2, 0x85, 0xE0, 0x9A, 0x3D, 0xC7, 0xA1, 0x21, 0x32, 6)     # DEVPROP_TYPE_STRING_LIST                
DEVPKEY_DrvPkg_Model                                       = DEVPROPKEY.define(0xCF73BB51, 0x3ABF, 0x44A2, 0x85, 0xE0, 0x9A, 0x3D, 0xC7, 0xA1, 0x21, 0x32, 2)     # DEVPROP_TYPE_STRING                     
DEVPKEY_DrvPkg_VendorWebSite                               = DEVPROPKEY.define(0xCF73BB51, 0x3ABF, 0x44A2, 0x85, 0xE0, 0x9A, 0x3D, 0xC7, 0xA1, 0x21, 0x32, 3)     # DEVPROP_TYPE_STRING                     
DEVPKEY_IndirectDisplay                                    = DEVPROPKEY.define(0xC50A3F10, 0xAA5C, 0x4247, 0xB8, 0x30, 0xD6, 0xA6, 0xF8, 0xEA, 0xA3, 0x10, 0x01)  
DEVPKEY_NAME                                               = DEVPROPKEY.define(0xB725F130, 0x47EF, 0x101A, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC, 10)    # DEVPROP_TYPE_STRING                     
DEVPKEY_Storage_Disk_Number                                = DEVPROPKEY.define(0x4D1EBEE8, 0x803,  0x4774, 0x98, 0x42, 0xB7, 0x7D, 0xB5, 0x2,  0x65, 0xE9, 5)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_Storage_Gpt_Name                                   = DEVPROPKEY.define(0x4D1EBEE8, 0x803,  0x4774, 0x98, 0x42, 0xB7, 0x7D, 0xB5, 0x2,  0x65, 0xE9, 9)     # DEVPROP_TYPE_STRING                     
DEVPKEY_Storage_Gpt_Type                                   = DEVPROPKEY.define(0x4D1EBEE8, 0x803,  0x4774, 0x98, 0x42, 0xB7, 0x7D, 0xB5, 0x2,  0x65, 0xE9, 8)     # DEVPROP_TYPE_GUID                       
DEVPKEY_Storage_Mbr_Type                                   = DEVPROPKEY.define(0x4D1EBEE8, 0x803,  0x4774, 0x98, 0x42, 0xB7, 0x7D, 0xB5, 0x2,  0x65, 0xE9, 7)     # DEVPROP_TYPE_BYTE                       
DEVPKEY_Storage_Partition_Number                           = DEVPROPKEY.define(0x4D1EBEE8, 0x803,  0x4774, 0x98, 0x42, 0xB7, 0x7D, 0xB5, 0x2,  0x65, 0xE9, 6)     # DEVPROP_TYPE_UINT32                     
DEVPKEY_Storage_Portable                                   = DEVPROPKEY.define(0x4D1EBEE8, 0x803,  0x4774, 0x98, 0x42, 0xB7, 0x7D, 0xB5, 0x2,  0x65, 0xE9, 2)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Storage_Removable_Media                            = DEVPROPKEY.define(0x4D1EBEE8, 0x803,  0x4774, 0x98, 0x42, 0xB7, 0x7D, 0xB5, 0x2,  0x65, 0xE9, 3)     # DEVPROP_TYPE_BOOLEAN                    
DEVPKEY_Storage_System_Critical                            = DEVPROPKEY.define(0x4D1EBEE8, 0x803,  0x4774, 0x98, 0x42, 0xB7, 0x7D, 0xB5, 0x2,  0x65, 0xE9, 4)     # DEVPROP_TYPE_BOOLEAN                    
FILE_TYPE_NOTIFICATION_GUID_CRASHDUMP_FILE                 =       GUID.define(0x9D453EB7, 0xD2A6, 0x4DBD, 0xA2, 0xE3, 0xFB, 0xD0, 0xED, 0x91, 0x09, 0xA9) 
FILE_TYPE_NOTIFICATION_GUID_HIBERNATION_FILE               =       GUID.define(0xB7624D64, 0xB9A3, 0x4CF8, 0x80, 0x11, 0x5B, 0x86, 0xC9, 0x40, 0xE7, 0xB7) 
FILE_TYPE_NOTIFICATION_GUID_PAGE_FILE                      =       GUID.define(0x0D0A64A1, 0x38FC, 0x4DB8, 0x9F, 0xE7, 0x3F, 0x43, 0x52, 0xCD, 0x7C, 0x5C) 
GUID_DEVCLASS_1394                                         =       GUID.define(0x6BDD1FC1, 0x810F, 0x11D0, 0xBE, 0xC7, 0x08, 0x00, 0x2B, 0xE2, 0x09, 0x2F) 
GUID_DEVCLASS_1394DEBUG                                    =       GUID.define(0x66F250D6, 0x7801, 0x4A64, 0xB1, 0x39, 0xEE, 0xA8, 0x0A, 0x45, 0x0B, 0x24) 
GUID_DEVCLASS_61883                                        =       GUID.define(0x7EBEFBC0, 0x3200, 0x11D2, 0xB4, 0xC2, 0x00, 0xA0, 0xC9, 0x69, 0x7D, 0x07) 
GUID_DEVCLASS_ADAPTER                                      =       GUID.define(0x4D36E964, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_APMSUPPORT                                   =       GUID.define(0xD45B1C18, 0xC8FA, 0x11D1, 0x9F, 0x77, 0x00, 0x00, 0xF8, 0x05, 0xF5, 0x30) 
GUID_DEVCLASS_AVC                                          =       GUID.define(0xC06FF265, 0xAE09, 0x48F0, 0x81, 0x2C, 0x16, 0x75, 0x3D, 0x7C, 0xBA, 0x83) 
GUID_DEVCLASS_BATTERY                                      =       GUID.define(0x72631E54, 0x78A4, 0x11D0, 0xBC, 0xF7, 0x00, 0xAA, 0x00, 0xB7, 0xB3, 0x2A) 
GUID_DEVCLASS_BIOMETRIC                                    =       GUID.define(0x53D29EF7, 0x377C, 0x4D14, 0x86, 0x4B, 0xEB, 0x3A, 0x85, 0x76, 0x93, 0x59) 
GUID_DEVCLASS_BLUETOOTH                                    =       GUID.define(0xE0CBF06C, 0xCD8B, 0x4647, 0xBB, 0x8A, 0x26, 0x3B, 0x43, 0xF0, 0xF9, 0x74) 
GUID_DEVCLASS_CAMERA                                       =       GUID.define(0xCA3E7AB9, 0xB4C3, 0x4AE6, 0x82, 0x51, 0x57, 0x9E, 0xF9, 0x33, 0x89, 0x0F) 
GUID_DEVCLASS_CDROM                                        =       GUID.define(0x4D36E965, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_COMPUTER                                     =       GUID.define(0x4D36E966, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_DECODER                                      =       GUID.define(0x6BDD1FC2, 0x810F, 0x11D0, 0xBE, 0xC7, 0x08, 0x00, 0x2B, 0xE2, 0x09, 0x2F) 
GUID_DEVCLASS_DISKDRIVE                                    =       GUID.define(0x4D36E967, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_DISPLAY                                      =       GUID.define(0x4D36E968, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_DOT4                                         =       GUID.define(0x48721B56, 0x6795, 0x11D2, 0xB1, 0xA8, 0x00, 0x80, 0xC7, 0x2E, 0x74, 0xA2) 
GUID_DEVCLASS_DOT4PRINT                                    =       GUID.define(0x49CE6AC8, 0x6F86, 0x11D2, 0xB1, 0xE5, 0x00, 0x80, 0xC7, 0x2E, 0x74, 0xA2) 
GUID_DEVCLASS_EHSTORAGESILO                                =       GUID.define(0x9DA2B80F, 0xF89F, 0x4A49, 0xA5, 0xC2, 0x51, 0x1B, 0x08, 0x5B, 0x9E, 0x8A) 
GUID_DEVCLASS_ENUM1394                                     =       GUID.define(0xC459DF55, 0xDB08, 0x11D1, 0xB0, 0x09, 0x00, 0xA0, 0xC9, 0x08, 0x1F, 0xF6) 
GUID_DEVCLASS_EXTENSION                                    =       GUID.define(0xE2F84CE7, 0x8EFA, 0x411C, 0xAA, 0x69, 0x97, 0x45, 0x4C, 0xA4, 0xCB, 0x57) 
GUID_DEVCLASS_FDC                                          =       GUID.define(0x4D36E969, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_FIRMWARE                                     =       GUID.define(0xF2E7DD72, 0x6468, 0x4E36, 0xB6, 0xF1, 0x64, 0x88, 0xF4, 0x2C, 0x1B, 0x52) 
GUID_DEVCLASS_FLOPPYDISK                                   =       GUID.define(0x4D36E980, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_GPS                                          =       GUID.define(0x6BDD1FC3, 0x810F, 0x11D0, 0xBE, 0xC7, 0x08, 0x00, 0x2B, 0xE2, 0x09, 0x2F) 
GUID_DEVCLASS_HDC                                          =       GUID.define(0x4D36E96A, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_HIDCLASS                                     =       GUID.define(0x745A17A0, 0x74D3, 0x11D0, 0xB6, 0xFE, 0x00, 0xA0, 0xC9, 0x0F, 0x57, 0xDA) 
GUID_DEVCLASS_HOLOGRAPHIC                                  =       GUID.define(0xD612553D, 0x06B1, 0x49CA, 0x89, 0x38, 0xE3, 0x9E, 0xF8, 0x0E, 0xB1, 0x6F) 
GUID_DEVCLASS_IMAGE                                        =       GUID.define(0x6BDD1FC6, 0x810F, 0x11D0, 0xBE, 0xC7, 0x08, 0x00, 0x2B, 0xE2, 0x09, 0x2F) 
GUID_DEVCLASS_INFINIBAND                                   =       GUID.define(0x30EF7132, 0xD858, 0x4A0C, 0xAC, 0x24, 0xB9, 0x02, 0x8A, 0x5C, 0xCA, 0x3F) 
GUID_DEVCLASS_INFRARED                                     =       GUID.define(0x6BDD1FC5, 0x810F, 0x11D0, 0xBE, 0xC7, 0x08, 0x00, 0x2B, 0xE2, 0x09, 0x2F) 
GUID_DEVCLASS_KEYBOARD                                     =       GUID.define(0x4D36E96B, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_LEGACYDRIVER                                 =       GUID.define(0x8ECC055D, 0x047F, 0x11D1, 0xA5, 0x37, 0x00, 0x00, 0xF8, 0x75, 0x3E, 0xD1) 
GUID_DEVCLASS_MEDIA                                        =       GUID.define(0x4D36E96C, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_MEDIUM_CHANGER                               =       GUID.define(0xCE5939AE, 0xEBDE, 0x11D0, 0xB1, 0x81, 0x00, 0x00, 0xF8, 0x75, 0x3E, 0xC4) 
GUID_DEVCLASS_MEMORY                                       =       GUID.define(0x5099944A, 0xF6B9, 0x4057, 0xA0, 0x56, 0x8C, 0x55, 0x02, 0x28, 0x54, 0x4C) 
GUID_DEVCLASS_MODEM                                        =       GUID.define(0x4D36E96D, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_MONITOR                                      =       GUID.define(0x4D36E96E, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_MOUSE                                        =       GUID.define(0x4D36E96F, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_MTD                                          =       GUID.define(0x4D36E970, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_MULTIFUNCTION                                =       GUID.define(0x4D36E971, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_MULTIPORTSERIAL                              =       GUID.define(0x50906CB8, 0xBA12, 0x11D1, 0xBF, 0x5D, 0x00, 0x00, 0xF8, 0x05, 0xF5, 0x30) 
GUID_DEVCLASS_NET                                          =       GUID.define(0x4D36E972, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_NETCLIENT                                    =       GUID.define(0x4D36E973, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_NETDRIVER                                    =       GUID.define(0x87EF9AD1, 0x8F70, 0x49EE, 0xB2, 0x15, 0xAB, 0x1F, 0xCA, 0xDC, 0xBE, 0x3C) 
GUID_DEVCLASS_NETSERVICE                                   =       GUID.define(0x4D36E974, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_NETTRANS                                     =       GUID.define(0x4D36E975, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_NODRIVER                                     =       GUID.define(0x4D36E976, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_PCMCIA                                       =       GUID.define(0x4D36E977, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_PNPPRINTERS                                  =       GUID.define(0x4658EE7E, 0xF050, 0x11D1, 0xB6, 0xBD, 0x00, 0xC0, 0x4F, 0xA3, 0x72, 0xA7) 
GUID_DEVCLASS_PORTS                                        =       GUID.define(0x4D36E978, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_PRINTER                                      =       GUID.define(0x4D36E979, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_PRINTERUPGRADE                               =       GUID.define(0x4D36E97A, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_PRINTQUEUE                                   =       GUID.define(0x1ED2BBF9, 0x11F0, 0x4084, 0xB2, 0x1F, 0xAD, 0x83, 0xA8, 0xE6, 0xDC, 0xDC) 
GUID_DEVCLASS_PROCESSOR                                    =       GUID.define(0x50127DC3, 0x0F36, 0x415E, 0xA6, 0xCC, 0x4C, 0xB3, 0xBE, 0x91, 0x0B, 0x65) 
GUID_DEVCLASS_SBP2                                         =       GUID.define(0xD48179BE, 0xEC20, 0x11D1, 0xB6, 0xB8, 0x00, 0xC0, 0x4F, 0xA3, 0x72, 0xA7) 
GUID_DEVCLASS_SCMDISK                                      =       GUID.define(0x53966CB1, 0x4D46, 0x4166, 0xBF, 0x23, 0xC5, 0x22, 0x40, 0x3C, 0xD4, 0x95) 
GUID_DEVCLASS_SCMVOLUME                                    =       GUID.define(0x53CCB149, 0xE543, 0x4C84, 0xB6, 0xE0, 0xBC, 0xE4, 0xF6, 0xB7, 0xE8, 0x06) 
GUID_DEVCLASS_SCSIADAPTER                                  =       GUID.define(0x4D36E97B, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_SECURITYACCELERATOR                          =       GUID.define(0x268C95A1, 0xEDFE, 0x11D3, 0x95, 0xC3, 0x00, 0x10, 0xDC, 0x40, 0x50, 0xA5) 
GUID_DEVCLASS_SENSOR                                       =       GUID.define(0x5175D334, 0xC371, 0x4806, 0xB3, 0xBA, 0x71, 0xFD, 0x53, 0xC9, 0x25, 0x8D) 
GUID_DEVCLASS_SIDESHOW                                     =       GUID.define(0x997B5D8D, 0xC442, 0x4F2E, 0xBA, 0xF3, 0x9C, 0x8E, 0x67, 0x1E, 0x9E, 0x21) 
GUID_DEVCLASS_SMARTCARDREADER                              =       GUID.define(0x50DD5230, 0xBA8A, 0x11D1, 0xBF, 0x5D, 0x00, 0x00, 0xF8, 0x05, 0xF5, 0x30) 
GUID_DEVCLASS_SMRDISK                                      =       GUID.define(0x53487C23, 0x680F, 0x4585, 0xAC, 0xC3, 0x1F, 0x10, 0xD6, 0x77, 0x7E, 0x82) 
GUID_DEVCLASS_SMRVOLUME                                    =       GUID.define(0x53B3CF03, 0x8F5A, 0x4788, 0x91, 0xB6, 0xD1, 0x9E, 0xD9, 0xFC, 0xCC, 0xBF) 
GUID_DEVCLASS_SOFTWARECOMPONENT                            =       GUID.define(0x5C4C3332, 0x344D, 0x483C, 0x87, 0x39, 0x25, 0x9E, 0x93, 0x4C, 0x9C, 0xC8) 
GUID_DEVCLASS_SOUND                                        =       GUID.define(0x4D36E97C, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_SYSTEM                                       =       GUID.define(0x4D36E97D, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_TAPEDRIVE                                    =       GUID.define(0x6D807884, 0x7D21, 0x11CF, 0x80, 0x1C, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_UCM                                          =       GUID.define(0xE6F1AA1C, 0x7F3B, 0x4473, 0xB2, 0xE8, 0xC9, 0x7D, 0x8A, 0xC7, 0x1D, 0x53) 
GUID_DEVCLASS_UNKNOWN                                      =       GUID.define(0x4D36E97E, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVCLASS_USB                                          =       GUID.define(0x36FC9E60, 0xC465, 0x11CF, 0x80, 0x56, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00) 
GUID_DEVCLASS_VOLUME                                       =       GUID.define(0x71A27CDD, 0x812A, 0x11D0, 0xBE, 0xC7, 0x08, 0x00, 0x2B, 0xE2, 0x09, 0x2F) 
GUID_DEVCLASS_VOLUMESNAPSHOT                               =       GUID.define(0x533C5B84, 0xEC70, 0x11D2, 0x95, 0x05, 0x00, 0xC0, 0x4F, 0x79, 0xDE, 0xAF) 
GUID_DEVCLASS_WCEUSBS                                      =       GUID.define(0x25DBCE51, 0x6C8F, 0x4A72, 0x8A, 0x6D, 0xB5, 0x4C, 0x2B, 0x4F, 0xC8, 0x35) 
GUID_DEVCLASS_WPD                                          =       GUID.define(0xEEC5AD98, 0x8080, 0x425F, 0x92, 0x2A, 0xDA, 0xBF, 0x3D, 0xE3, 0xF6, 0x9A) 
GUID_DEVINTERFACE_CDCHANGER                                =       GUID.define(0x53F56312, 0xB6BF, 0x11D0, 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B) 
GUID_DEVINTERFACE_CDROM                                    =       GUID.define(0x53F56308, 0xB6BF, 0x11D0, 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B) 
GUID_DEVINTERFACE_COMPORT                                  =       GUID.define(0x86E0D1E0, 0x8089, 0x11D0, 0x9C, 0xE4, 0x08, 0x00, 0x3E, 0x30, 0x1F, 0x73) 
GUID_DEVINTERFACE_DISK                                     =       GUID.define(0x53F56307, 0xB6BF, 0x11D0, 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B) 
GUID_DEVINTERFACE_DISPLAY_ADAPTER                          =       GUID.define(0x5B45201D, 0xF2F2, 0x4F3B, 0x85, 0xBB, 0x30, 0xFF, 0x1F, 0x95, 0x35, 0x99) 
GUID_DEVINTERFACE_FLOPPY                                   =       GUID.define(0x53F56311, 0xB6BF, 0x11D0, 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B) 
GUID_DEVINTERFACE_HID                                      =       GUID.define(0x4D1E55B2, 0xF16F, 0x11CF, 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30) 
GUID_DEVINTERFACE_HIDDEN_VOLUME                            =       GUID.define(0x7F108A28, 0x9833, 0x4B3B, 0xB7, 0x80, 0x2C, 0x6B, 0x5F, 0xA5, 0xC0, 0x62) 
GUID_DEVINTERFACE_KEYBOARD                                 =       GUID.define(0x884B96C3, 0x56EF, 0x11D1, 0xBC, 0x8C, 0x00, 0xA0, 0xC9, 0x14, 0x05, 0xDD) 
GUID_DEVINTERFACE_MEDIUMCHANGER                            =       GUID.define(0x53F56310, 0xB6BF, 0x11D0, 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B) 
GUID_DEVINTERFACE_MONITOR                                  =       GUID.define(0xE6F07B5F, 0xEE97, 0x4A90, 0xB0, 0x76, 0x33, 0xF5, 0x7B, 0xF4, 0xEA, 0xA7) 
GUID_DEVINTERFACE_MOUSE                                    =       GUID.define(0x378de44c, 0x56ef, 0x11d1, 0xbc, 0x8c, 0x00, 0xa0, 0xc9, 0x14, 0x05, 0xdd) 
GUID_DEVINTERFACE_PARTITION                                =       GUID.define(0x53F5630A, 0xB6BF, 0x11D0, 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B) 
GUID_DEVINTERFACE_SCM_PHYSICAL_DEVICE                      =       GUID.define(0x4283609D, 0x4DC2, 0x43BE, 0xBB, 0xB4, 0x4F, 0x15, 0xDF, 0xCE, 0x2C, 0x61) 
GUID_DEVINTERFACE_SERENUM_BUS_ENUMERATOR                   =       GUID.define(0x4D36E978, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18) 
GUID_DEVINTERFACE_SERVICE_VOLUME                           =       GUID.define(0x6EAD3D82, 0x25EC, 0x46BC, 0xB7, 0xFD, 0xC1, 0xF0, 0xDF, 0x8F, 0x50, 0x37) 
GUID_DEVINTERFACE_SES                                      =       GUID.define(0x1790C9EC, 0x47D5, 0x4DF3, 0xB5, 0xAF, 0x9A, 0xDF, 0x3C, 0xF2, 0x3E, 0x48) 
GUID_DEVINTERFACE_STORAGEPORT                              =       GUID.define(0x2ACCFE60, 0xC130, 0x11D2, 0xB0, 0x82, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B) 
GUID_DEVINTERFACE_TAPE                                     =       GUID.define(0x53F5630B, 0xB6BF, 0x11D0, 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B) 
GUID_DEVINTERFACE_UNIFIED_ACCESS_RPMB                      =       GUID.define(0x27447C21, 0xBCC3, 0x4D07, 0xA0, 0x5B, 0xA3, 0x39, 0x5B, 0xB4, 0xEE, 0xE7) 
GUID_DEVINTERFACE_USB_BILLBOARD                            =       GUID.define(0x5E9ADAEF, 0xF879, 0x473F, 0xB8, 0x07, 0x4E, 0x5E, 0xA7, 0x7D, 0x1B, 0x1C) 
GUID_DEVINTERFACE_USB_DEVICE                               =       GUID.define(0xA5DCBF10, 0x6530, 0x11D2, 0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED) 
GUID_DEVINTERFACE_USB_HOST_CONTROLLER                      =       GUID.define(0x3ABF6F2D, 0x71C4, 0x462A, 0x8A, 0x92, 0x1E, 0x68, 0x61, 0xE6, 0xAF, 0x27) 
GUID_DEVINTERFACE_USB_HUB                                  =       GUID.define(0xF18A0E88, 0xC30C, 0x11D0, 0x88, 0x15, 0x00, 0xA0, 0xC9, 0x06, 0xBE, 0xD8) 
GUID_DEVINTERFACE_USB_HUB                                  =       GUID.define(0xf18a0e88, 0xc30c, 0x11d0, 0x88, 0x15, 0x00, 0xa0, 0xc9, 0x06, 0xbe, 0xd8) 
GUID_DEVINTERFACE_VIDEO_OUTPUT_ARRIVAL                     =       GUID.define(0x1AD9E4F0, 0xF88D, 0x4360, 0xBA, 0xB9, 0x4C, 0x2D, 0x55, 0xE5, 0x64, 0xCD) 
GUID_DEVINTERFACE_VMLUN                                    =       GUID.define(0x6F416619, 0x9F29, 0x42A5, 0xB2, 0x0B, 0x37, 0xE2, 0x19, 0xCA, 0x02, 0xB0) 
GUID_DEVINTERFACE_VOLUME                                   =       GUID.define(0x53F5630D, 0xB6BF, 0x11D0, 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B) 
GUID_DEVINTERFACE_WRITEONCEDISK                            =       GUID.define(0x53F5630C, 0xB6BF, 0x11D0, 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B) 
GUID_DISPLAY_DEVICE_ARRIVAL                                =       GUID.define(0x1CA05180, 0xA699, 0x450A, 0x9A, 0x0C, 0xDE, 0x4F, 0xBE, 0x3D, 0xDD, 0x89) 
GUID_HID_INTERFACE_HIDPARSE                                =       GUID.define(0xF5C315A5, 0x69AC, 0x4BC2, 0x92, 0x79, 0xD0, 0xB6, 0x45, 0x76, 0xF4, 0x4B) 
GUID_HID_INTERFACE_NOTIFY                                  =       GUID.define(0x2C4E2E88, 0x25E6, 0x4C33, 0x88, 0x2F, 0x3D, 0x82, 0xE6, 0x07, 0x36, 0x81) 
GUID_SCM_PD_HEALTH_NOTIFICATION                            =       GUID.define(0x9DA2D386, 0x72F5, 0x4EE3, 0x81, 0x55, 0xEC, 0xA0, 0x67, 0x8E, 0x3B, 0x6)  
GUID_SCM_PD_PASSTHROUGH_INVDIMM                            =       GUID.define(0x4309AC30, 0x0D11, 0x11E4, 0x91, 0x91, 0x08, 0x00, 0x20, 0x0C, 0x9A, 0x66) 
GUID_USB_WMI_DEVICE_PERF_INFO                              =       GUID.define(0x66C1AA3C, 0x499F, 0x49A0, 0xA9, 0xA5, 0x61, 0xE2, 0x35, 0x9F, 0x64, 0x7)  
GUID_USB_WMI_STD_DATA                                      =       GUID.define(0x4E623B20, 0xCB14, 0x11D1, 0xB3, 0x31, 0x00, 0xA0, 0xC9, 0x59, 0xBB, 0xD2) 
GUID_USB_WMI_STD_NOTIFICATION                              =       GUID.define(0x4E623B20, 0xCB14, 0x11D1, 0xB3, 0x31, 0x00, 0xA0, 0xC9, 0x59, 0xBB, 0xD2) 
GUID_USB_WMI_SURPRISE_REMOVAL_NOTIFICATION                 =       GUID.define(0x9BBBF831, 0xA2F2, 0x43B4, 0x96, 0xD1, 0x86, 0x94, 0x4B, 0x59, 0x14, 0xB3) 

class DeviceRegistryProperty(ReverseLookUpEnum):
    SPDRP_DEVICEDESC                  = 0x00000000  # DeviceDesc (R/W)
    SPDRP_HARDWAREID                  = 0x00000001  # HardwareID (R/W)
    SPDRP_COMPATIBLEIDS               = 0x00000002  # CompatibleIDs (R/W)
    SPDRP_UNUSED0                     = 0x00000003  # unused
    SPDRP_SERVICE                     = 0x00000004  # Service (R/W)
    SPDRP_UNUSED1                     = 0x00000005  # unused
    SPDRP_UNUSED2                     = 0x00000006  # unused
    SPDRP_CLASS                       = 0x00000007  # Class (R--tied to ClassGUID)
    SPDRP_CLASSGUID                   = 0x00000008  # ClassGUID (R/W)
    SPDRP_DRIVER                      = 0x00000009  # Driver (R/W)
    SPDRP_CONFIGFLAGS                 = 0x0000000A  # ConfigFlags (R/W)
    SPDRP_MFG                         = 0x0000000B  # Mfg (R/W)
    SPDRP_FRIENDLYNAME                = 0x0000000C  # FriendlyName (R/W)
    SPDRP_LOCATION_INFORMATION        = 0x0000000D  # LocationInformation (R/W)
    SPDRP_PHYSICAL_DEVICE_OBJECT_NAME = 0x0000000E  # PhysicalDeviceObjectName (R)
    SPDRP_CAPABILITIES                = 0x0000000F  # Capabilities (R)
    SPDRP_UI_NUMBER                   = 0x00000010  # UiNumber (R)
    SPDRP_UPPERFILTERS                = 0x00000011  # UpperFilters (R/W)
    SPDRP_LOWERFILTERS                = 0x00000012  # LowerFilters (R/W)
    SPDRP_BUSTYPEGUID                 = 0x00000013  # BusTypeGUID (R)
    SPDRP_LEGACYBUSTYPE               = 0x00000014  # LegacyBusType (R)
    SPDRP_BUSNUMBER                   = 0x00000015  # BusNumber (R)
    SPDRP_ENUMERATOR_NAME             = 0x00000016  # Enumerator Name (R)
    SPDRP_SECURITY                    = 0x00000017  # Security (R/W, binary form)
    SPDRP_SECURITY_SDS                = 0x00000018  # Security (W, SDS form)
    SPDRP_DEVTYPE                     = 0x00000019  # Device Type (R/W)
    SPDRP_EXCLUSIVE                   = 0x0000001A  # Device is exclusive-access (R/W)
    SPDRP_CHARACTERISTICS             = 0x0000001B  # Device Characteristics (R/W)
    SPDRP_ADDRESS                     = 0x0000001C  # Device Address (R)
    SPDRP_UI_NUMBER_DESC_FORMAT       = 0X0000001D  # UiNumberDescFormat (R/W)
    SPDRP_DEVICE_POWER_DATA           = 0x0000001E  # Device Power Data (R)
    SPDRP_REMOVAL_POLICY              = 0x0000001F  # Removal Policy (R)
    SPDRP_REMOVAL_POLICY_HW_DEFAULT   = 0x00000020  # Hardware Removal Policy (R)
    SPDRP_REMOVAL_POLICY_OVERRIDE     = 0x00000021  # Removal Policy Override (RW)
    SPDRP_INSTALL_STATE               = 0x00000022  # Device Install State (R)
    SPDRP_LOCATION_PATHS              = 0x00000023  # Device Location Paths (R)
    SPDRP_BASE_CONTAINERID            = 0x00000024  # Base ContainerID (R)

class DEV_INTERFACE_FLAGS(Bitfield):
    SPINT_ACTIVE  = 0x00000001
    SPINT_DEFAULT = 0x00000002
    SPINT_REMOVED = 0x00000004

class DEVICE:
    classguid: GUID
    properties: dict[DEVPROPKEY, any]
    devnode: int
    interfaces: list[GUID]
    instanceID: str
    deviceID: str
    enumerator: str
    parent: DEVICE
    children: list[DEVICE]
    siblings: list[DEVICE]

    @classmethod
    def device_ids(cls, devices: list[DEVICE]) -> list[str]:
        """Converts device list into list of device IDs"""
        return list(map(lambda dev: dev.instanceID, devices))

    def __init__(self, declaration: str, classguid: GUID, properties: dict[DEVPROPKEY, any] = {}, interfaces: list[GUID] = [], parent: DEVICE = None, children: list[DEVICE] = [], siblings: list[DEVICE] = []):
        self.enumerator, self.deviceID, _ = declaration.split("\\")[:3]
        self.instanceID = declaration
        self.classguid = classguid
        self.properties = properties
        self.interfaces = interfaces
        self.devnode = -1
        self.siblings = siblings # This is the default value

        self.properties[DEVPKEY_Device_ClassGuid] = self.classguid
        self.properties[DEVPKEY_Device_EnumeratorName] = self.enumerator
        self.properties[DEVPKEY_Device_InstanceId] = self.instanceID

        self.setParent(parent)
        self.setChildren(children)

    def get_device_info(self, em: EMU):
        dev_info_class = SP_DEVINFO_DATA.ARCH32 if em.arch == 32 else SP_DEVINFO_DATA.ARCH64
        return dev_info_class(
            cbSize = C.sizeof(dev_info_class),
            ClassGuid = self.classguid,
            DevInst = self.devnode,
            Reserved = 0
        )
    
    def setParent(self, parent: DEVICE):
        """Sets parent and siblings"""
        from itertools import islice, dropwhile, takewhile, chain
        self.parent = parent
        if parent is not None:
            self.properties[DEVPKEY_Device_Parent] = parent.instanceID

            after = iter(parent.children)
            before = list(takewhile(lambda x: x is not self, after))
            self.siblings = list(chain(after, before))
            self.properties[DEVPKEY_Device_Siblings] = self.device_ids(self.siblings)

    def setChildren(self, children: list[DEVICE]):
        self.children = children
        self.properties[DEVPKEY_Device_Children] = self.device_ids(children)

    def registryPropertyKey(self, reg_property: DeviceRegistryProperty):
        from .registry import RegValueTypes as RVT
        DRP = DeviceRegistryProperty
        
        regPropToDevProp = {
            DRP.SPDRP_DEVICEDESC:                  (DEVPKEY_Device_DeviceDesc,            RVT.REG_SZ),
            DRP.SPDRP_HARDWAREID:                  (DEVPKEY_Device_HardwareIds,           RVT.REG_MULTI_SZ),
            DRP.SPDRP_COMPATIBLEIDS:               (DEVPKEY_Device_CompatibleIds,         RVT.REG_MULTI_SZ),
            DRP.SPDRP_SERVICE:                     (DEVPKEY_Device_Service,               RVT.REG_SZ),
            DRP.SPDRP_CLASS:                       (DEVPKEY_Device_Class,                 RVT.REG_SZ),
            DRP.SPDRP_CLASSGUID:                   (DEVPKEY_Device_ClassGuid,             RVT.REG_SZ),
            DRP.SPDRP_DRIVER:                      (DEVPKEY_Device_Driver,                RVT.REG_SZ),
            DRP.SPDRP_CONFIGFLAGS:                 (DEVPKEY_Device_ConfigFlags,           RVT.REG_DWORD),
            DRP.SPDRP_MFG:                         (DEVPKEY_Device_Manufacturer,          RVT.REG_SZ),
            DRP.SPDRP_FRIENDLYNAME:                (DEVPKEY_Device_FriendlyName,          RVT.REG_SZ),
            DRP.SPDRP_LOCATION_INFORMATION:        (DEVPKEY_Device_LocationInfo,          RVT.REG_SZ),
            DRP.SPDRP_PHYSICAL_DEVICE_OBJECT_NAME: (DEVPKEY_Device_PDOName,               RVT.REG_SZ),
            DRP.SPDRP_CAPABILITIES:                (DEVPKEY_Device_Capabilities,          RVT.REG_DWORD),
            DRP.SPDRP_UI_NUMBER:                   (DEVPKEY_Device_UINumber,              RVT.REG_DWORD),
            DRP.SPDRP_UPPERFILTERS:                (DEVPKEY_Device_UpperFilters,          RVT.REG_MULTI_SZ),
            DRP.SPDRP_LOWERFILTERS:                (DEVPKEY_Device_LowerFilters,          RVT.REG_MULTI_SZ),
            DRP.SPDRP_BUSTYPEGUID:                 (DEVPKEY_Device_BusTypeGuid,           RVT.REG_SZ),
            DRP.SPDRP_LEGACYBUSTYPE:               (DEVPKEY_Device_LegacyBusType,         RVT.REG_DWORD),
            DRP.SPDRP_BUSNUMBER:                   (DEVPKEY_Device_BusNumber,             RVT.REG_DWORD),
            DRP.SPDRP_ENUMERATOR_NAME:             (DEVPKEY_Device_EnumeratorName,        RVT.REG_SZ),
            DRP.SPDRP_SECURITY:                    (DEVPKEY_Device_Security,              RVT.REG_BINARY),
            DRP.SPDRP_SECURITY_SDS:                (DEVPKEY_Device_SecuritySDS,           RVT.REG_SZ),
            DRP.SPDRP_DEVTYPE:                     (DEVPKEY_Device_DevType,               RVT.REG_DWORD),
            DRP.SPDRP_EXCLUSIVE:                   (DEVPKEY_Device_Exclusive,             RVT.REG_DWORD),
            DRP.SPDRP_CHARACTERISTICS:             (DEVPKEY_Device_Characteristics,       RVT.REG_DWORD),
            DRP.SPDRP_ADDRESS:                     (DEVPKEY_Device_Address,               RVT.REG_DWORD),
            DRP.SPDRP_UI_NUMBER_DESC_FORMAT:       (DEVPKEY_Device_UINumberDescFormat,    RVT.REG_SZ),
            DRP.SPDRP_DEVICE_POWER_DATA:           (DEVPKEY_Device_PowerData,             RVT.REG_BINARY),
            DRP.SPDRP_REMOVAL_POLICY:              (DEVPKEY_Device_RemovalPolicy,         RVT.REG_DWORD),
            DRP.SPDRP_REMOVAL_POLICY_HW_DEFAULT:   (DEVPKEY_Device_RemovalPolicyDefault,  RVT.REG_DWORD),
            DRP.SPDRP_REMOVAL_POLICY_OVERRIDE:     (DEVPKEY_Device_RemovalPolicyOverride, RVT.REG_DWORD),
            DRP.SPDRP_INSTALL_STATE:               (DEVPKEY_Device_InstallState,          RVT.REG_DWORD),
            DRP.SPDRP_LOCATION_PATHS:              (DEVPKEY_Device_LocationPaths,         RVT.REG_MULTI_SZ),
            DRP.SPDRP_BASE_CONTAINERID:            (DEVPKEY_Device_BaseContainerId,       RVT.REG_SZ),
        }

        return regPropToDevProp.get(reg_property, (None, None))

    def getRegistryProperty(self, reg_property: DeviceRegistryProperty):
        from .registry import RegValueTypes as RVT
        prop_key, reg_type = self.registryPropertyKey(reg_property)

        if prop_key is None or reg_type is None:
            return (None, None)
        
        prop_val = self.properties.get(prop_key, None)
        if prop_val is None: # If the property is not defined, return just the type
            return (None, reg_type)
        
        if reg_type == RVT.REG_DWORD:
            output_value = int(prop_val)
        elif reg_type == RVT.REG_BINARY:
            output_value = bytes(prop_val)
        elif reg_type == RVT.REG_SZ:
            output_value = str(prop_val)
        elif reg_type == RVT.REG_MULTI_SZ:
            output_value = [str(val) for val in prop_val]
        else:
            raise RuntimeError(f"Cannot get property of unsupported registry data type: {reg_type._name_}")
        
        return (output_value, reg_type)


class DeviceManager:
    DEVICE_LIST: dict[int, DEVICE] = {}

    _next_devnode = 0

    @classmethod
    def forGuest(cls, filesystem):
        from copy import copy
        owner = getattr(filesystem, 'rootDir', None) or filesystem
        inventory = getattr(owner, 'setupDevices', None)
        if inventory is None and getattr(filesystem, 'setupDevicesRoot', owner) is owner:
            inventory = getattr(filesystem, 'setupDevices', None)
        if inventory is None:
            inventory = cls()
            inventory.devices = {}
            for index,device in cls.DEVICE_LIST.items():
                node = copy(device)
                node.properties = dict(device.properties)
                node.properties[DEVPKEY_Device_ClassGuid] = node.classguid
                node.properties[DEVPKEY_Device_EnumeratorName] = node.enumerator
                node.properties[DEVPKEY_Device_InstanceId] = node.instanceID
                inventory.devices[index] = node
            inventory.seedNodes = tuple(inventory.devices.values())
            inventory.private = {}
            inventory.nextNode = max(inventory.devices,default=-1)+1
            inventory.nextToken = 1
            owner.setupDevices = inventory
        return inventory

    @classmethod
    def registerDevice(cls, device: DEVICE, parent: DEVICE = None):
        """Registers a single device"""
        device.devnode = cls._next_devnode
        cls._next_devnode += 1
        cls.DEVICE_LIST[device.devnode] = device

        if device.parent is None:
            device.setParent(parent)

        cls.registerDeviceList(device.children, parent=device)

    @classmethod
    def registerDeviceList(cls, device_list: list[DEVICE], parent: DEVICE = None):
        """Registers several devices"""
        for dev in device_list:
            cls.registerDevice(dev, parent)

    @classmethod
    def findDevices(cls, classGUID: GUID = None, enumerator: str = None, interface: GUID = None, instanceID: str = None, deviceID: str = None, filesystem=None):
        devices = (cls.forGuest(filesystem).devices if filesystem is not None else cls.DEVICE_LIST).values()

        if instanceID is not None:
            devices = filter(lambda dev: dev.instanceID.lower() == instanceID.lower(), devices)

        if classGUID is not None:
            devices = filter(lambda dev: dev.classguid == classGUID, devices)

        if enumerator is not None:
            devices = filter(lambda dev: dev.enumerator.lower() == enumerator.lower(), devices)

        if interface is not None:
            devices = filter(lambda dev: interface in dev.interfaces, devices)

        if deviceID is not None:
            devices = filter(lambda dev: dev.deviceID.lower() == deviceID.lower(), devices)

        return devices


DeviceManager.registerDeviceList([
    DEVICE(
        classguid = None,
        declaration = "HTREE\\ROOT\\0",
        children = [
            DEVICE(
                classguid = GUID_DEVCLASS_MOUSE,
                declaration = "HID\\VID_17EF&PID_6019\\6&dd5fc45&0&0000",
                interfaces = [GUID_DEVINTERFACE_MOUSE, GUID_DEVINTERFACE_HID]
            ),
            DEVICE(
                classguid = GUID_DEVCLASS_KEYBOARD,
                declaration = "HID\\VID_04B3&PID_3025\\6&35FAA967&0&0000",
                interfaces = [GUID_DEVINTERFACE_KEYBOARD, GUID_DEVINTERFACE_HID]
            ),
            DEVICE(
                classguid = GUID_DEVCLASS_MONITOR,
                declaration = "DISPLAY\\ACI24A4\\5&3B924512&0&UID4353",
                interfaces = [GUID_DEVINTERFACE_MONITOR]
            ),
            DEVICE(
                classguid = GUID_DEVCLASS_DISKDRIVE,
                declaration = "SCSI\\DISK&VEN_NVME&PROD_MSI_M371_1TB\\5&2DAF7349&0&000000",
                interfaces = [GUID_DEVINTERFACE_DISK],
                properties = {
                    DEVPKEY_Device_HardwareIds: ['SCSI\\DiskNVMe________________________________MSI_M371_1TBEDFMF0.0', 'SCSI\\DiskNVMe________________________________MSI_M371_1TB', 'SCSI\\DiskNVMe____MSI_M371_1TB____F0.0', 'SCSI\\DiskNVMe____MSI_M371_1TB____', 'SCSI\\DiskNVMe____', 'SCSI\\NVMe____MSI_M371_1TB____F', 'NVMe____MSI_M371_1TB____F', 'GenDisk']
                }
            )
        ]
    ),
])