#!/usr/bin/env python3

# -*- coding: utf-8 -*-

import os
import sys
import struct
import json
import time

import tkinter.messagebox
import tkinter as tk
import tkinter.font as font

import smartcard
import smartcard.util
import smartcard.System

MAX_PIN_LENGTH = 12

# Native messaging payloads can contain eID file contents (identity data),
# activation tokens and signature material, and the browser may retain the
# host's stderr in its logs. Diagnostics are therefore opt-in (CONNECTIVE_DEBUG)
# and redacted before they are written.
SENSITIVE_KEYS = frozenset({'activationtoken', 'data', 'signature'})
REDACTED = '<redacted>'
OMITTED = '<unparseable message omitted>'
TRUTHY = {'1', 'true', 'yes', 'on'}


def debug_enabled():
    """Return True only when the user explicitly opts in via CONNECTIVE_DEBUG."""
    return os.environ.get('CONNECTIVE_DEBUG', '').strip().lower() in TRUTHY


def _redact(value):
    """Recursively replace sensitive values while keeping the message shape."""
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            name = str(key).strip().lower()
            if name in SENSITIVE_KEYS:
                redacted[key] = REDACTED
            elif name == 'hash' and isinstance(item, str):
                # The digest itself may be sensitive, but its length is useful
                # to troubleshoot; keep the length and drop the value.
                redacted[key] = '<hash:%d>' % len(item)
            else:
                redacted[key] = _redact(item)
        return redacted
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value]
    return value


def redact_native_message(text):
    """Return a loggable representation of a native messaging JSON payload.

    Unparseable input is replaced by a placeholder instead of being echoed:
    a truncated request may still contain identity data.
    """
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        return OMITTED
    return json.dumps(_redact(payload), sort_keys=True)

# To Use the Numpad pincode entry style set the parameter below to False Original backend.
# To Use the input box pincode entry style set this parameter to True.
INPUTWINDOW = False

# Numpad pincode entry style class.
class NumpadWindow(tk.Frame):
    def __init__(self, master=None):
        tk.Frame.__init__(self, master)
        self.master = master
        self.pack(fill=tk.BOTH, expand=1)

        self.master.wm_title("Connective")
        self.master.resizable(False, False)

        text_large_font = font.Font(size=16)
        self.text_pincode = tk.Label(self, font=text_large_font, width=12)
        self.text_pincode.grid(row=1, column=1 ,columnspan=3)
        self.pincode = ''

        button_large_font = font.Font(size=24, weight='bold')
        for i in range(10):
            if i == 0:
                button_r = 5
                button_c = 2
            else:
                button_r = (i - 1) // 3 + 2
                button_c = (i - 1) % 3 + 1
            b = tk.Button(self, text=i, font=button_large_font, \
                          width=3, height=2, \
                          command=lambda i=i: self.click_button(i))
            b.grid(row=button_r, column=button_c)

        button_c = tk.Button(self, text="C", font=button_large_font, width=3, height=2, \
                             command=self.click_button_c)
        button_c.grid(row=5, column=1)
        button_ok = tk.Button(self, text="Ok", font=button_large_font, width=3, height=2, \
                              command=self.click_button_ok)
        button_ok.grid(row=5, column=3)

        self.master.bind("<Key>", self.key_pressed)


    def __add_code(self, char):
        if len(self.pincode) < MAX_PIN_LENGTH and char in '1234567890':
            self.pincode += char
            self.text_pincode.config(text='*' * len(self.pincode))
        elif len(self.pincode) > 0 and char in [ chr(8), 'c', 'C' ]:
            self.pincode = self.pincode[:-1]
            self.text_pincode.config(text='*' * len(self.pincode))
        elif char in [ chr(27), 'q', 'Q' ]:
            self.pincode = ''
            self.master.destroy()
        elif char == chr(13):
            self.master.destroy()


    def click_button(self, c):
        self.__add_code('%d' % c)


    def click_button_c(self):
        self.__add_code('c')


    def click_button_ok(self):
        self.__add_code(chr(13))


    def key_pressed(self, event):
        self.__add_code(event.char)


    def get_pincode(self):
        return self.pincode


    def get_pincode_as_hex(self):
        pincode_list = [ ]
        # add pincode in high and low nibbles
        for index, digit in enumerate(self.pincode):
            if index % 2 == 0:
                pincode_list.append(int(digit) * 16 + 15)
            else:
                pincode_list[int(index / 2)] += int(digit) - 15
        # pad with 0xFF
        while len(pincode_list) < 6:
            pincode_list.append(0xFF)

        return pincode_list



# Input Box pincode entry style class.
class InputWindow(tk.Frame):
    def __init__(self, master=None):
        tk.Frame.__init__(self, master)
        self.master = master
        self.pack(fill=tk.BOTH, expand=1, padx=20, pady=20)
        self.pincode = ''

        self.master.wm_title("Connective")
        self.master.resizable(False, False)

        # Validation-registration: Only nummeric chars maybe entered
        vcmd = (self.register(self._validate_numeric), '%P')

        # Large fonts for better readability
        large_font = font.Font(size=16)
        button_font = font.Font(size=14, weight='bold')

        # Label above input field
        self.label_info = tk.Label(self, text="Enter ID card pincode:", font=large_font)
        self.label_info.grid(row=0, column=0, columnspan=3, pady=(0, 10), sticky="w")

        # Entry field - Starts by default as hidden (*)
        self.entry_pincode = tk.Entry(
            self, 
            font=large_font, 
            width=15, 
            show='*', 
            validate='key', 
            validatecommand=vcmd
        )
        self.entry_pincode.grid(row=1, column=0, columnspan=2, ipady=5, padx=(0, 5), sticky="we")
        self.entry_pincode.focus_set() # Sets cursor in entry field

        # Show / Hide button (Eye functionality)
        self.btn_toggle = tk.Button(self, text="Show", font=button_font, width=6, command=self.toggle_visibility)
        self.btn_toggle.grid(row=1, column=2, ipady=2, sticky="nsew")

        # Frame for action buttons (Clear & OK)
        actions_frame = tk.Frame(self)
        actions_frame.grid(row=2, column=0, columnspan=3, pady=(15, 0), sticky="we")
        actions_frame.columnconfigure(0, weight=1)
        actions_frame.columnconfigure(1, weight=1)

        # Clear button (C)
        button_c = tk.Button(actions_frame, text="Clear", font=button_font, bg="#d9534f", fg="white", command=self.click_button_c)
        button_c.grid(row=0, column=0, padx=(0, 5), ipady=5, sticky="we")

        # Ok button
        button_ok = tk.Button(actions_frame, text="OK", font=button_font, bg="#5cb85c", fg="white", command=self.click_button_ok)
        button_ok.grid(row=0, column=1, padx=(5, 0), ipady=5, sticky="we")

        # Link keyboard inputs (Enter, Backspace, Esc) to some functions.
        self.master.bind("<Return>", lambda e: self.click_button_ok())
        self.master.bind("<Escape>", lambda e: self.close_window())


    def _validate_numeric(self, new_value):
        # Check for only nummeric input and not exceeding max pincode lenght
        if not new_value:
            self.pincode = ''
            return True
        if new_value.isdigit() and len(new_value) <= MAX_PIN_LENGTH:
            self.pincode = new_value
            return True
        return False


    def toggle_visibility(self):
        # toggle between visible or hidden input field
        if self.entry_pincode.cget('show') == '*':
            self.entry_pincode.config(show='')
            self.btn_toggle.config(text='Hide')
        else:
            self.entry_pincode.config(show='*')
            self.btn_toggle.config(text='Show')


    def click_button_c(self):
        # Clears the entire input field
        self.entry_pincode.delete(0, tk.END)
        self.pincode = ''


    def click_button_ok(self):
        # ads the pincode and runs the further code in backend then closes it
        self.master.destroy()


    def close_window(self):
        # closes with esc button
        self.click_button_c()
        self.master.destroy()


    def get_pincode_as_hex(self):
        pincode_list = [ ]
        # add pincode in high and low nibbles
        for index, digit in enumerate(self.pincode):
            if index % 2 == 0:
                pincode_list.append(int(digit) * 16 + 15)
            else:
                pincode_list[int(index / 2)] += int(digit) - 15
        # pad with 0xFF
        while len(pincode_list) < 6:
            pincode_list.append(0xFF)

        return pincode_list



UNKNOWN_CARD = 0
BEID_CARD = 1
MAESTRO_CARD = 2

class CardReaderFactory:
    def __init__(self):
        self.card_readers = smartcard.System.readers()


    def __detect_card(self, card_reader, card_type=None):
        if not card_type or card_type == BEID_CARD:
            beid_card = BeIdCard(card_reader)
            if beid_card.is_card_present():
                return beid_card
        if not card_type or card_type == MAESTRO_CARD:
            maestro_card = MaestroCard(card_reader)
            if maestro_card.is_card_present():
                return maestro_card
        # otherwise we have either an unsupported card or no card at all
        return BaseCard(card_reader)


    def get_reader_list(self):
        reader_list = []
        for index, card_reader in enumerate(self.card_readers):
            card = self.__detect_card(card_reader)

            reader = {}
            reader['index'] = index
            reader['library'] = '__cardcomm__' # modify to pyscard?
            reader['name'] = card_reader.name
            if card.is_card_present():
                reader['atr'] = card.get_atr()
            reader['cardPresent'] = card.is_card_present()
            reader['cardType'] = card.get_connective_card_type()

            reader_list.append(reader)

        return reader_list


    def find_reader(self, reader_name, card_type):
        card_reader_list = [ r for r in self.card_readers if r.name == reader_name]
        if len(card_reader_list) > 0:
            card_reader = card_reader_list[0]
            return self.__detect_card(card_reader, card_type)
        else:
            return None



class BaseCard:
    def __init__(self, card_reader):
        self._card_reader = card_reader
        self._connection = None
        self._atr = None
        self._applet_response = None
        self._6c_delay = 0

        self._connect()
        self._applet_selected = self._select_applet()


    def __del__(self):
        if self._connection:
            self._connection.disconnect()


    def get_atr(self):
        return self._atr


    def is_card_present(self):
        return (self._connection and self._applet_selected)


    def get_connective_card_type(self):
        return UNKNOWN_CARD


    def _verify_atr(self):
        return False


    def _connect(self):
        if self._card_reader:
            try:
                self._connection = self._card_reader.createConnection()
                self._connection.connect()
                self._atr = smartcard.util.toHexString(self._connection.getATR()).replace(' ', '')
                if not self._verify_atr():
                    self._connection.disconnect()
                    self._connection = None
            except smartcard.Exceptions.NoCardException:
                self._connection = None


    def _get_applet_aid(self):
        return None


    def _send_apdu(self, apdu):
        data, sw1, sw2 = self._connection.transmit(apdu)
        if len(data) == 0:
            if sw1 == 0x61:
                while sw1 == 0x61:
                    extra_data, sw1, sw2 = self._connection.transmit([ 0x00, 0xC0, 0x00, 0x00, sw2 ])
                    data.extend(extra_data)
            if sw1 == 0x6C:
                time.sleep(self._6c_delay / 1000)
                data, sw1, sw2 = self._connection.transmit(apdu[0:4] + [ sw2 ] + apdu[5:])
        return data, sw1, sw2


    def _select_applet(self):
        applet_aid = self._get_applet_aid()
        if self._connection and applet_aid:
            data, sw1, sw2 = self._send_apdu(applet_aid)
            if sw1 == 0x90 and sw2 == 0x00:
                self._applet_response = smartcard.util.toHexString(data).replace(' ', '')
                return True
            else:
                return False
        else:
            return False



BELPIC_AID = [ 0x00, 0xA4, 0x04, 0x0C, 0x0C, 0xA0, 0x00, 0x00, 0x01, 0x77, 0x50, 0x4B,
               0x43, 0x53, 0x2D, 0x31, 0x35 ]

if sys.platform == "darwin":
    MAX_APDU_READ_LEN = 248
else:
    MAX_APDU_READ_LEN = 252

CCID_VERIFY_START = 0x01
CCID_VERIFY_FINISH = 0x02
CCID_VERIFY_DIRECT = 0x06
CCID_CHANGE_START = 0x03
CCID_CHANGE_FINISH = 0x04
CCID_CHANGE_DIRECT = 0x07

AUTHENTICATION_KEY = 0x82
NON_REPUDIATION_KEY = 0x83

# ref https://github.com/Fedict/eid-mw/blob/master/doc/sdk/documentation/Applet%201.7%20eID%20Cards/Public_Belpic_Applet_v1%207_Ref_Manual%20-%20A01.pdf
class BeIdCard(BaseCard):
    def __init__(self, card_reader):
        super().__init__(card_reader)
        self.get_instance = self.__get_instance()

        # Card data
        self.__serialnr = None
        self.__appletversion = None
        self._selected_file_id = None
        self.card_data = self.__get_card_data()

        if self.card_data:
            # disabled to maximally protect privacy
            #log('Card serial nr: %s' % smartcard.util.toHexString(self.__serialnr).replace(' ', ''))
            log('Card applet version: %x' % self.__appletversion)
            log('Card 0x6C delay required: %d ms' % self._6c_delay)

        # Card reader ioctls, to be detected
        self.__ioctls_detected = False
        self.__ioctl_verify_start = None
        self.__ioctl_verify_finish = None
        self.__ioctl_verify_direct = None
        self.__ioctl_change_start = None
        self.__ioctl_change_finish = None
        self.__ioctl_change_direct = None


    def is_card_present(self):
        return (super().is_card_present() and self.get_instance)


    def get_connective_card_type(self):
        return BEID_CARD


    def _verify_atr(self):
        # Belgium Electronic ID card or Belgian Eid virtual test card
        # ref: http://ludovic.rousseau.free.fr/softwares/pcsc-tools/smartcard_list.txt
        return self._atr in ['3B9894400AA503010101AD1310',
                             '3B9813400AA503010101AD1311',
                             '3B989540FFD000480101AD1321',
                             '3B7F96000080318065B085040120120FFF829000']


    def _get_applet_aid(self):
        return [ 0x00, 0xA4, 0x04, 0x00, 0x0F, 0xA0, 0x00, 0x00, 0x00, 0x30, 0x29, 0x05,
                 0x70, 0x00, 0xAD, 0x13, 0x10, 0x01, 0x01, 0xFF ]


    def __get_instance(self):
        if self._connection:
            data, sw1, sw2 = self._send_apdu(BELPIC_AID)
            if sw1 == 0x6A and sw2 in [ 0x82, 0x86 ]:
                # Perhaps the applet is no longer selected
                self._applet_selected = self._select_applet()
                if self._applet_selected:
                    data, sw1, sw2 = self._send_apdu(BELPIC_AID)
            if sw1 == 0x90 and sw2 == 0x00:
                return True
            else:
                return False
        else:
            return False


    def __get_card_data(self):
        if self._connection:
            # Get Card Data (compatible with all applets)
            data, sw1, sw2 = self._send_apdu([ 0x80, 0xE4, 0x00, 0x00, 0x1C ])
            if sw1 == 0x90 and sw2 == 0x00 and len(data) > 23:
                self.__serialnr = data[0:16]
                self.__appletversion = data[21]

                if self.__appletversion >= 0x18:
                    # Use applet 1.8-specific extended card data
                    data, sw1, sw2 = self._send_apdu([ 0x80, 0xE4, 0x00, 0x01, 0x1F ])

                if data[22] == 0x00 and data[23] == 0x01:
                    self._6c_delay = 50
            else:
                return None

            return data
        else:
            return None


    def get_card_version(self):
        return self.__appletversion


    def select_file(self, file_id):
        '''
        Selects the file at absolute path file_id in preparation of a call to read_selected_file()
        '''
        bin_file_id = smartcard.util.toBytes(file_id)
        request_data = [ 0x00, 0xA4, 0x08, 0x0C, len(bin_file_id) ] + bin_file_id
        data, sw1, sw2 = self._send_apdu(request_data)
        if sw1 == 0x90 and sw2 == 0x00:
            self._selected_file_id = file_id
            return True
        else:
            return False


    def read_selected_file(self):
        '''
        Read the contents of the selected file. select_file() should have been called before.
        '''
        MAX_READ_RETRIES = 5
        file_contents = []
        offset = 0
        is_eof = False
        while not is_eof:
            request_data = [ 0x00, 0xB0, int(offset / 256), offset % 256, MAX_APDU_READ_LEN ]
            data, sw1, sw2 = self._send_apdu(request_data)
            if sw1 == 0x90 and sw2 == 0x00 and len(data) > 0:
                file_contents.extend(data)
                offset += len(data)
                if len(data) < MAX_APDU_READ_LEN:
                    is_eof = True
            elif (sw1 == 0x6B and sw2 == 0x00) or (sw1 == 0x69 and sw2 == 0x86) \
                    or (sw1 == 0x90 and sw2 == 0x00 and len(data) == 0):
                recovered = False
                for _ in range(MAX_READ_RETRIES):
                    if self._selected_file_id is not None:
                        self.select_file(self._selected_file_id)
                    data, sw1, sw2 = self._send_apdu(request_data)
                    if sw1 == 0x90 and sw2 == 0x00 and len(data) > 0:
                        file_contents.extend(data)
                        offset += len(data)
                        if len(data) < MAX_APDU_READ_LEN:
                            is_eof = True
                        recovered = True
                        break
                    elif not ((sw1 == 0x6B and sw2 == 0x00) or (sw1 == 0x69 and sw2 == 0x86) \
                            or (sw1 == 0x90 and sw2 == 0x00 and len(data) == 0)):
                        break
                if not recovered:
                    is_eof = True
            else:
                # general error
                is_eof = True
                file_contents = None
        return file_contents


    def __verify_feature(self, feature, feature_ccid, ioctl_value):
        if feature[0] == feature_ccid:
            return 256 * (256 * ((256 * feature[2]) + feature[3]) + feature[4]) + feature[5]
        else:
            return ioctl_value


    def __get_reader_features(self):
        if self.__ioctls_detected:
            return

        try:
            features = self._connection.control(smartcard.scard.SCARD_CTL_CODE(3400), [])
            i = 0
            while i < len(features):
                feature = features[i:i+6]
                self.__ioctl_verify_start = \
                    self.__verify_feature(feature, CCID_VERIFY_START, self.__ioctl_verify_start)
                self.__ioctl_verify_finish = \
                    self.__verify_feature(feature, CCID_VERIFY_FINISH, self.__ioctl_verify_finish)
                self.__ioctl_verify_direct = \
                    self.__verify_feature(feature, CCID_VERIFY_DIRECT, self.__ioctl_verify_direct)
                self.__ioctl_change_start = \
                    self.__verify_feature(feature, CCID_CHANGE_START, self.__ioctl_change_start)
                self.__ioctl_change_finish = \
                    self.__verify_feature(feature, CCID_CHANGE_FINISH, self.__ioctl_change_finish)
                self.__ioctl_change_direct = \
                    self.__verify_feature(feature, CCID_CHANGE_DIRECT, self.__ioctl_change_direct)
                i += 6
        except:
            # Card reader ioctls cannot be detected: assume no keypad
            self.__ioctl_verify_start = False
            self.__ioctl_verify_finish = False
            self.__ioctl_verify_direct = False
            self.__ioctl_change_start = False
            self.__ioctl_change_finish = False
            self.__ioctl_change_direct = False

        self.__ioctls_detected = True


    def is_pin_pad_available(self):
        '''
        This function returns True if a pinpad is available on the card reader. Contrary to the
        Connective application a card is required to be present here.
        '''
        # Is this hardcoded on model number in the Connective application?
        # VASCO DIGIPASS 850, VASCO DIGIPASS 870, VASCO DIGIPASS 875, VASCO DIGIPASS 920, APG8201
        self.__get_reader_features()

        if self.__ioctl_verify_direct:
            return True
        elif self.__ioctl_verify_start and self.__ioctl_verify_finish:
            return True
        else:
            return False


    def EMSA_PKCS1_V1_5_ENCODE(self, sha256hash):
        '''
        Implement the EMSA-PKCS1-V1_5-ENCODE function, as defined in PKCS#1 v2.1 (RFC3447, 9.2).
        EMSA-PKCS1-V1_5-ENCODE actually accepts the message M as input, and hash it internally.
        Here, we expect that the message has already been hashed instead.

        ref: https://github.com/pycrypto/pycrypto/blob/master/lib/Crypto/Signature/PKCS1_v1_5.py#L173
        '''
        # requires pycryptodome
        # from Crypto.Util.asn1 import DerSequence, DerNull, DerOctetString, DerObjectId
        # from Crypto.Util.py3compat import bchr
        '''
        # SHA256 Identifier OID for use with PKCS#1 v1.5.
        digestAlgo  = DerSequence([
                        DerObjectId('2.16.840.1.101.3.4.2.1').encode(),
                        DerNull().encode()
                        ])

        digest = DerOctetString(sha256hash)
        digestInfo  = DerSequence([
                        digestAlgo.encode(),
                        digest.encode()
                        ]).encode()

        return digestInfo
        '''
        pass


    def select_coding_algorithm(self, key_selector):
        '''
        Select RSASSA-PKCS1_v15 SHA256 algorithm (0x08) with either the authentication or
        the non repudiation private key.
        '''
        # RSASSA-PKCS1_v15 without predefined padding algorithm (0x01) can also be selected but then
        # the data to sign must be EMSA-PKCS1-v1_5 encoded first. See EMSA_PKCS1_V1_5_ENCODE above.
        data, sw1, sw2 = self._send_apdu([ 0x00, 0x22, 0x41, 0xB6, 0x05,
                                           0x04, 0x80, 0x08, 0x84, key_selector ])
        if sw1 == 0x90 and sw2 == 0x00:
            return True
        else:
            return False


    def authenticate_pin(self):
        '''
        This function requests the user to authenticate using their PIN code.
        Result is a tuple containing a boolean indicating succesful authentication and an integer
        containing the amount of retries left.
        '''
        self.__get_reader_features()

        control_request = []
        control_request.append(0x1E) # timeout in seconds (0: default timeout)
        control_request.append(0x1E) # timeout in seconds after first key stroke
        control_request.append(0x89) # formatting options
        control_request.append(0x47) # length (in bytes) of the PIN block
        control_request.append(0x04) # where (if needed) to put the PIN length
        control_request.append(0x0C) # max number of PIN digits
        control_request.append(0x04) # min number of PIN digits
        control_request.append(0x02) # e.g. 0x02: "OK" button pressed
        control_request.append(0x01) # number of messages to display
        control_request.append(0x04) # LANG_ID code (english = 0x0409)
        control_request.append(0x09)
        control_request.append(0x00) # Message index (should be 00)
        control_request.append(0x00) # T=1 block prologue field to use (fill with 00)
        control_request.append(0x00)
        control_request.append(0x00)
        control_request.append(0x0D) # length of the following field
        control_request.append(0x00)
        control_request.append(0x00)
        control_request.append(0x00)
        # APDU to send to the card (to be completed by the reader)
        control_request += [ 0x00, 0x20, 0x00, 0x01, 0x08, 0x20, 0xFF,
                             0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF ]

        sw1 = 0x00
        sw2 = 0x00
        if self.__ioctl_verify_direct:
            tkinter.messagebox.showinfo(title='Connective', \
                                        message='The Connective Browser Plugin requests your ' + \
                                                'eID PIN code on the secure pinpad reader [%s]' \
                                                % self._card_reader.name)

            data = self._connection.control(self.__ioctl_verify_direct, control_request)
            sw1 = data[0]
            sw2 = data[1]
        elif self.__ioctl_verify_start and self.__ioctl_verify_finish:
            tkinter.messagebox.showinfo(title='Connective', \
                                        message='The Connective Browser Plugin requests your ' + \
                                                'eID PIN code on the secure pinpad reader [%s]' \
                                                % self._card_reader.name)

            data = self._connection.control(self.__ioctl_verify_start, control_request)
            data = self._connection.control(self.__ioctl_verify_finish, [ ])
            sw1 = data[0]
            sw2 = data[1]
        else:
            root = tk.Tk()
            if INPUTWINDOW:
                # Use Input Window Class
                numpad = InputWindow(root)
            else:
                # Use Numpad Window Class
                numpad = NumpadWindow(root)
            root.mainloop()

            if len(numpad.pincode) > 0:
                # verify pincode
                data, sw1, sw2 = self._send_apdu([ 0x00, 0x20, 0x00, 0x01, 0x08,
                                                   0x20 + len(numpad.pincode) ] + \
                                                   numpad.get_pincode_as_hex() + [ 0xFF ])

        if sw1 == 0x63 and sw2 >= 0xC0 and sw2 <= 0xCF:
            # PIN incorrect - untested
            return (False, sw2 - 0xC0)
        elif sw1 == 0x69 and sw2 == 0x83:
            # PIN blocked - untested
            return (False, 0)
        elif sw1 == 0x90 and sw2 == 0x00:
            # PIN correct
            return (True, -1)
        else:
            # Card reader or card returned any other error - unrecoverable
            return (False, 0)


    def sign(self, data_to_sign):
        '''
        Signs the given data using the connected card. A call to authenticate_pin() is required
        first to fulfill the access conditions.
        '''
        bin_data_to_sign = smartcard.util.toBytes(data_to_sign)
        request_data = [ 0x00, 0x2A, 0x9E, 0x9A, len(bin_data_to_sign) ] + \
                         bin_data_to_sign #+ [ 0x00 ]
        data, sw1, sw2 = self._send_apdu(request_data)
        if sw1 == 0x90 and sw2 == 0x00:
            return smartcard.util.toHexString(data).replace(' ', '')
        else:
            return None


    def log_off(self):
        data, sw1, sw2 = self._send_apdu([ 0x80, 0xE6, 0x00, 0x00 ])
        if sw1 == 0x90 and sw2 == 0x00:
            return True
        else:
            return False



class MaestroCard(BaseCard):
    def __init__(self, card_reader):
        super().__init__(card_reader)


    def get_connective_card_type(self):
        return MAESTRO_CARD


    def _verify_atr(self):
        # ref: http://ludovic.rousseau.free.fr/softwares/pcsc-tools/smartcard_list.txt
        return self._atr in ['3B2F00806910800001A10A010159830E9000',
                             '3B6E000080318066B0840C016E0183009000',
                             '3B67000000000000009000',
                             '3B67000085203630789000'] # incomplete


    def _get_applet_aid(self):
        return [ 0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x04, 0x30, 0x60 ]


    def get_applet_response(self):
        return self._applet_response


    def get_processing_options(self):
        data, sw1, sw2 = self._send_apdu([ 0x80, 0xA8, 0x00, 0x00, 0x02, 0x83, 0x00 ])
        if sw1 == 0x90 and sw2 == 0x00:
            return smartcard.util.toHexString(data).replace(' ', ''), '9000'
        else:
            return None, '%02X%02X' % (sw1, sw2)


    def read_record(self, sfi, record):
        data, sw1, sw2 = self._send_apdu([ 0x00, 0xB2, record, (sfi << 3) + 4, 0x00 ])
        if sw1 == 0x90 and sw2 == 0x00:
            return smartcard.util.toHexString(data).replace(' ', ''), '9000'
        else:
            return None, '%02X%02X' % (sw1, sw2)



class Parameters:
    def __init__(self, message):
        self.message = message
        self.error_code = None
        self.error = None


    def __verify_field_exists(self, field):
        if field not in self.message:
            self.error_code = 99
            self.error = 'Message [%s] misses a field named [%s]' % (json.dumps(self.message), field)


    def __string_is_hex(self, string):
        return not any([ char for char in string if (char.upper() not in '0123456789ABCDEF') ])


    def __verify_field_is_hex(self, field, maxlen):
        value = self.message[field]
        if len(value) > maxlen or not self.__string_is_hex(value):
            if field == 'fileId':
                self.error_code = 3
            else:
                self.error_code = 7
            self.error = 'Invalid data [%s]. Should be maximum %d hex characters' % (value, maxlen)


    def __verify_field_is_valid_hash(self, field):
        value = self.message[field]
        if len(value) not in [ 40, 64, 128 ] or not self.__string_is_hex(value):
            self.error_code = 7
            self.error = 'Invalid hash [%s]; should be either 20, 32 or 64 bytes' % value


    def contains(self, field):
        if not self.error_code:
            self.__verify_field_exists(field)
        return self


    def contains_hex(self, field, maxlen):
        if not self.error_code:
            self.__verify_field_exists(field)
        if not self.error_code:
            self.__verify_field_is_hex(field, maxlen)
        return self


    def contains_hash(self, field):
        if not self.error_code:
            self.__verify_field_exists(field)
        if not self.error_code:
            self.__verify_field_is_valid_hash(field)
        return self



def log(message):
    """Write a diagnostic line to stderr, only when explicitly enabled.

    Native messaging payloads are redacted here, so callers pass the raw
    request/response (optionally prefixed with 'IN ' or 'OUT '). Text that is
    not a JSON payload, such as exception messages, is written verbatim.
    """
    if not debug_enabled():
        return
    prefix = ''
    body = message
    for candidate in ('IN ', 'OUT '):
        if body.startswith(candidate):
            prefix = candidate
            body = body[len(candidate):]
            break
    if prefix:
        body = redact_native_message(body)
    sys.stderr.write(prefix + body + '\n')


def read_native_message():
    text_length_bytes = sys.stdin.buffer.read(4)

    if len(text_length_bytes) == 0:
        return None

    text_length = struct.unpack('@I', text_length_bytes)[0]
    text = str(sys.stdin.buffer.read(text_length), 'utf-8')
    log('IN ' + text)

    return text


def send_native_message(response):
    log('OUT ' + response)
    response_bytes = bytes(response, 'utf-8')
    sys.stdout.buffer.write(struct.pack('@I', len(response_bytes)))
    sys.stdout.buffer.write(response_bytes)
    sys.stdout.buffer.flush()


def get_error(error_code, message):
    response = {}
    response['error'] = {}
    response['error']['code'] = error_code
    response['error']['id'] = error_code
    response['error']['message'] = message
    return response


def verify_activation_token(token):
    '''
    Verify if the given token is valid.
    '''
    #TODO Not clear what the token contains or how it must be verified. For now always return valid.
    return True


def process_get_info():
    response = {}
    response['version'] = '2.0.2'
    response['binVersion'] = '2.0.13'
    return response


def process_get_readers():
    card_reader_factory = CardReaderFactory()
    reader_list = card_reader_factory.get_reader_list()
    if len(reader_list) == 0:
        return get_error(2, 'Error getting readers (Comm 0x80100001) (0)')
    else:
        response = {}
        response['readerList'] = reader_list
        return response


def process_read_file(request_json):
    params = Parameters(request_json).contains('reader').contains_hex('fileId', 64)
    if params.error_code:
        return get_error(params.error_code, params.error)

    request_reader = request_json['reader']
    request_file_id = request_json['fileId']

    card_reader_factory = CardReaderFactory()
    card_reader = card_reader_factory.find_reader(request_reader, BEID_CARD)
    if not card_reader:
        return get_error(0, 'Card reader %s not found' % request_reader)
    elif not isinstance(card_reader, BeIdCard) or not card_reader.is_card_present():
        return get_error(99, 'error calling SCardConnect (0x80100069) (0x0)')
    elif not card_reader.select_file(request_file_id):
        return get_error(5, 'Error reading file (Comm 0x6a87) (0xa4080c)')
    else:
        data = card_reader.read_selected_file()
        if data:
            response = {}
            response['data'] = smartcard.util.toHexString(data).replace(' ', '')
            return response
        else:
            return get_error(5, 'Error reading file (Comm 0x6a87) (0xa4080c)')


def compute_signature(request_reader, request_hash, key_selector):
    card_reader_factory = CardReaderFactory()
    card_reader = card_reader_factory.find_reader(request_reader, BEID_CARD)
    if not card_reader:
        return get_error(0, 'Card reader %s not found' % request_reader)
    elif not isinstance(card_reader, BeIdCard) or not card_reader.is_card_present():
        return get_error(99, 'error calling SCardConnect (0x80100069) (0x0)')

    is_authenticated = False
    retries_left = -1
    if not key_selector or card_reader.select_coding_algorithm(key_selector):
        (is_authenticated, retries_left) = card_reader.authenticate_pin()
        signature = None
        if is_authenticated:
            if request_hash and key_selector:
                card_reader.select_coding_algorithm(key_selector)
                signature = card_reader.sign(request_hash)
            ignore_result = card_reader.log_off()

    # TODO not sure about this section, not tested with wrong or blocked PIN code
    response = {}
    response['pinRemainingAttempts'] = retries_left
    response['pinValid'] = is_authenticated
    if request_hash and key_selector:
        if signature:
            response['valid'] = True
            response['signature'] = signature
        else:
            response['valid'] = False
    else:
        response['valid'] = True

    return response


def process_compute_authentication(request_json):
    params = Parameters(request_json).contains('reader').contains_hash('hash')
    if params.error_code:
        return get_error(params.error_code, params.error)

    return compute_signature(request_json['reader'], request_json['hash'], AUTHENTICATION_KEY)


def process_pin_pad_available(request_json):
    params = Parameters(request_json).contains('reader')
    if params.error_code:
        return get_error(params.error_code, params.error)

    request_reader = request_json['reader']

    card_reader_factory = CardReaderFactory()
    card_reader = card_reader_factory.find_reader(request_reader, BEID_CARD)
    if not card_reader:
        return get_error(0, 'Card reader %s not found' % request_reader)
    elif not isinstance(card_reader, BeIdCard) or not card_reader.is_card_present():
        return get_error(99, 'error calling SCardConnect (0x80100069) (0x0)')

    response = {}
    response['available'] = card_reader.is_pin_pad_available()

    return response


def process_verify_pin(request_json):
    params = Parameters(request_json).contains('reader')
    if params.error_code:
        return get_error(params.error_code, params.error)

    return compute_signature(request_json['reader'], None, None)


def process_compute_signature(request_json):
    params = Parameters(request_json).contains('reader').contains_hash('hash')
    if params.error_code:
        return get_error(params.error_code, params.error)

    return compute_signature(request_json['reader'], request_json['hash'], NON_REPUDIATION_KEY)


def process_select_maestro(request_json):
    params = Parameters(request_json).contains('reader')
    if params.error_code:
        return get_error(params.error_code, params.error)

    request_reader = request_json['reader']

    card_reader_factory = CardReaderFactory()
    card_reader = card_reader_factory.find_reader(request_reader, MAESTRO_CARD)
    if not card_reader:
        return get_error(0, 'Card reader %s not found' % request_reader)
    elif not isinstance(card_reader, MaestroCard) or not card_reader.is_card_present():
        return get_error(99, 'error calling SCardConnect (0x80100069) (0x0)')

    response = {}
    response['data'] = card_reader.get_applet_response()

    return response


def process_get_processing_options(request_json):
    params = Parameters(request_json).contains('reader').contains_hex('data', 256)
    if params.error_code:
        return get_error(params.error_code, params.error)

    request_reader = request_json['reader']

    card_reader_factory = CardReaderFactory()
    card_reader = card_reader_factory.find_reader(request_reader, MAESTRO_CARD)
    if not card_reader:
        return get_error(0, 'Card reader %s not found' % request_reader)
    elif not isinstance(card_reader, MaestroCard) or not card_reader.is_card_present():
        return get_error(99, 'error calling SCardConnect (0x80100069) (0x0)')

    data, swcode = card_reader.get_processing_options()

    if data:
        response = {}
        response['data'] = data
        return response
    else:
        return get_error(11, 'SW CODE: 0x0000%s' % swcode)


def process_read_record(request_json):
    params = Parameters(request_json).contains('reader').contains('sfi').contains('record')
    if params.error_code:
        return get_error(params.error_code, params.error)

    request_reader = request_json['reader']

    # The Connective application sets the value to 0 for non-numerical input
    # but since we can predict the outcome there is no need to send the APDU
    sfi = 0
    try:
        sfi = int(request_json['sfi'])
    except ValueError:
        return get_error(11, 'SW CODE: 0x00006A82')

    record = 0
    try:
        record = int(request_json['record'])
    except ValueError:
        return get_error(11, 'SW CODE: 0x00006A86')

    card_reader_factory = CardReaderFactory()
    card_reader = card_reader_factory.find_reader(request_reader, MAESTRO_CARD)
    if not card_reader:
        return get_error(0, 'Card reader %s not found' % request_reader)
    elif not isinstance(card_reader, MaestroCard) or not card_reader.is_card_present():
        return get_error(99, 'error calling SCardConnect (0x80100069) (0x0)')

    data, swcode = card_reader.read_record(sfi, record)

    if data:
        response = {}
        response['data'] = data
        return response
    else:
        return get_error(11, 'SW CODE: 0x0000%s' % swcode)


def process_compute_sign_challenge(request_json):
    params = Parameters(request_json) \
        .contains('reader') \
        .contains('language') \
        .contains('transaction') \
        .contains_hex('hash', 100)
    if params.error_code:
        return get_error(params.error_code, params.error)

    return get_error(8, 'Failed to determine sign challenge features (0x0) (0x0)')


def main():
    request = read_native_message()
    response_json = {}

    try:
        request_json = json.loads(request)

        if 'activationToken' in request_json and \
           not verify_activation_token(request_json['activationToken']):
            response_json = get_error(10, 'Activation required')
        elif 'cmd' not in request_json:
            # the browser extension blocks this case
            response_json = get_error(99, 'No request received after 10 seconds')
        elif request_json['cmd'] == 'GET_INFO':
            response_json = process_get_info()
        elif request_json['cmd'] == 'GET_READERS':
            response_json = process_get_readers()
        elif request_json['cmd'] == 'READ_FILE':
            response_json = process_read_file(request_json)
        elif request_json['cmd'] == 'COMPUTE_AUTHENTICATION':
            response_json = process_compute_authentication(request_json)
        elif request_json['cmd'] == 'PIN_PAD_AVAILABLE':
            response_json = process_pin_pad_available(request_json)
        elif request_json['cmd'] == 'VERIFY_PIN':
            response_json = process_verify_pin(request_json)
        elif request_json['cmd'] == 'COMPUTE_SIGNATURE':
            response_json = process_compute_signature(request_json)
        elif request_json['cmd'] == 'SELECT_MAESTRO':
            response_json = process_select_maestro(request_json)
        elif request_json['cmd'] == 'GET_PROCESSING_OPTIONS':
            response_json = process_get_processing_options(request_json)
        elif request_json['cmd'] == 'READ_RECORD':
            response_json = process_read_record(request_json)
        elif request_json['cmd'] == 'COMPUTE_SIGN_CHALLENGE':
            response_json = process_compute_sign_challenge(request_json)
        else:
            response_json = get_error(99, 'Error handling JSON message [%s]. Unknown command [%s]' \
                                                            % (request, request_json['cmd']))
    except json.decoder.JSONDecodeError:
        response_json = get_error(99, 'No request received after 10 seconds')
    except Exception as e:
        log(str(e))
        # any other exception - exit gracefully
        response_json = get_error(99, 'No request received after 10 seconds')

    send_native_message(json.dumps(response_json))


if __name__ == "__main__":
    main()
