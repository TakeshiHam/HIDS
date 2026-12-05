from scapy.all import  sniff, rdpcap, conf, wrpcap, IP, TCP, UDP, ICMP, ARP
from scapy.interfaces import show_interfaces, get_if_list, ifaces
from scapy.error import Scapy_Exception
from pathlib import Path
from datetime import datetime

def load_capture():
    cap_choice = None

    print("Select a capture method:")
    print("  1. Live Capture")
    print("  2. File Caputre")

    while not (cap_choice == 1 or cap_choice == 2):
        print("Please select an option: ", end='')
        
        try:
            cap_choice = int(input())
        except:
            print("Invalid input.")
    
    if cap_choice == 1:
        return live_capture()
    elif cap_choice == 2:
        return file_capture()
        
def live_capture():
    if_choice = -1
    interfaces = [iface.name for iface in conf.ifaces.values()]

    interfaces.append("all")

    if_len = len(interfaces)

    print("\nPlease select one of the following interfaces to capture")

    for i in range(if_len):
        print(' ', i + 1, '. ', interfaces[i], sep='')
    
    while if_choice not in range(1, if_len + 1):
        try:
            if_choice = int(input("Please enter the interface you would like to capture: "))

            if if_choice < 0 or if_choice > if_len:
                raise ValueError
        except:
            print("Invalid interface.")

    interfaces.pop() # Remove "all" from interfaces list

    duration = 60

    try:
        duration = int(input("Enter desired capture duration in seconds: "))
    except:
        print("Error capturing duration, defaulted to 60 seconds.")
    
    if if_choice == 1 + len(interfaces):  
        print("Capturing all interfaces...")
        capture = sniff(timeout=duration)
    else:
        print("\nCapturing interface", interfaces[if_choice - 1]+'...')
        capture = sniff(iface=interfaces[if_choice - 1], timeout=duration)

    try:
        current_time = (datetime.now()).strftime("%Y%m%d%H%M%S")

        output_file = "capture-" + current_time + ".pcapng" 

        wrpcap(output_file, capture)

        print("Capture written to", output_file)
    except Exception as e:
        print("Error writing capture to output.pcapng:", e)

    return capture

def file_capture():                    
    capture = None
    file_not_found = True

    print()
    
    while file_not_found:
        try:
            input_file = input("Please enter the capture file you would like to read from: ")

            if not Path(input_file).is_file():
                raise FileExistsError 

            try: 
                capture = rdpcap(input_file)
            except:
                print("Error reading capture.\n")
            finally:
                file_not_found = False
        except Scapy_Exception as e:
            print(e.args[0])

            if e.args[0] == "No data could be read!":
                file_not_found = False
        except FileExistsError:
            print("File does not exist.")
        except:
            print("Invalid file.")  

    return capture

def generate_report(capture):
    detect_access(capture)

    detect_recon(capture)

    detect_dos(capture)

    detect_malware(capture)

    detect_spikes(capture)


def detect_recon(capture):
    print()

def detect_access(capture):
    print()

def detect_dos(capture):
    print()

def detect_malware(capture):
    print()

def detect_spikes(capture):
    print()

capture = None

while capture is None:
    capture = load_capture()

print("Capture successfully loaded.")

generate_report(capture)