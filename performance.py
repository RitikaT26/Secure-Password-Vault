import matplotlib.pyplot as matp
import time
from cryptography.fernet import Fernet

key= Fernet.generate_key()
fer= Fernet(key)

lens= [8,12,16,24,32,48]
enct=[]

for l in lens:
    data= 'A'*l
    start= time.time()
    for i in range(1000):
        fer.encrypt(data.encode())
    end= time.time()
    enct.append((end-start)/1000)

matp.plot(lens, enct)
matp.xlabel("Password Length")
matp.ylabel("Average Encryption Time (seconds)")
matp.title("Encryption Time vs Password Length")
matp.savefig("encryption graph.png")
matp.show()