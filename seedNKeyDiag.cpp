//*****************************************************************************
/// @file        seedNKeyXcpWin.c
/// @author      Alex Lunkenheimer (ETAS/PAC-Lr)
/// @responsible author
/// @brief       DLL-Main for Seed'n Key for XCP
/// @history     2002-09-16,Lr: - draft
///              2003-02-07,Lr: - DLL-API using extern "C"
///                             - adapted privileges to XCP-Spec V1.0,Rev22
//*****************************************************************************

//*****************************************************************************
//                               includes
//*****************************************************************************
#include <assert.h>
#include "seedNKeyDiag.h"
#include "cmac.h"

//*****************************************************************************
//                               variables
//*****************************************************************************

//*****************************************************************************
//                               prototypes
//*****************************************************************************

//*****************************************************************************
/// @fn   DllMain ... Windows DLL entrance point
//*****************************************************************************
KEYGEN_API GenerateKeyEx(
	const unsigned char* ipSeedArray,              /* Array for the seed [in] */
	unsigned int iSeedArraySize,                   /* Length of the array for the seed [in] */
	const unsigned int iSecurityLevel,             /* Security level [in] */
	const char* ipVariant,                         /* Name of the active variant [in] */
	unsigned char* iopKeyArray,                    /* Array for the key [in, out] */
	unsigned int iMaxKeyArraySize,                 /* Maximum length of the array for the key [in] */
	unsigned int& oActualKeyArraySize)             /* Length of the key [out] */
{
	static unsigned char aes_key_03[16] =
	{
		0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
		0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
	};/* 2703_PINCODE */
	static unsigned char aes_key_05[16] =
	{
		0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
		0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
	};/* 2705_PINCODE */
	static unsigned char aes_key_61[16] =
	{
		0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
		0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
	};/* 2761_PINCODE */
	static unsigned char aes_key_default[16] =
	{
		0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
		0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
	};/* default_PINCODE */
	unsigned char mac[16];
	unsigned char Seed[16];
	memcpy(Seed, ipSeedArray, 16);


	//begin calculate key from seed------------------------------------------------------------
	switch (iSecurityLevel)
	{
	case 0x01://for security access with Services 0x27 01 ->0x27 02
		aes_cmac(Seed, 16, mac,aes_key_03);
		break;
	case 0x03://for security access with Services 0x27 03 -> 0x27 04
		aes_cmac(Seed, 16, mac, aes_key_03);
		break;
	case 0x05://for security access with Services 0x27 05 -> 0x27 06
		aes_cmac(Seed, 16, mac, aes_key_05);
		break;
	case 0x61://for security access with Services 0x27 09 ->0x27 0A
		aes_cmac(Seed, 16, mac, aes_key_61);
		break;
	default:
		aes_cmac(Seed, 16, mac, aes_key_default);
		break;
	}
	//end calculate key from seed------------------------------------------------------------
	//Copy key to the output buffer 
	//Note: The first byte of the key array will be the first key byte of the bus message
	memcpy(iopKeyArray, mac, 16);
	//setting length of key
	oActualKeyArraySize = 16;
	return KGRE_Ok;
}
