import tkinter as tk
from tkinter import ttk, messagebox
from cryptography.fernet import Fernet
import sqlite3
import secrets
import string
import hashlib
import os
import base64
import time
from hashlib import pbkdf2_hmac

db_file= "passwords.db"
salt_file= "salt.bin"
master_file= "master.hash"
iterations= 200000

def derive_key(passwd, salt):
    key = pbkdf2_hmac("sha256",passwd.encode(),salt, iterations)
    return base64.urlsafe_b64encode(key)

def setup_master():
    if not os.path.exists(salt_file):
        salt= os.urandom(16)
        with open(salt_file,"wb") as f:
            f.write(salt)

        pwd= simple_input("Set Master Password: ")
        hashed= hashlib.sha256(pwd.encode()).hexdigest()
        with open(master_file, "w") as f:
            f.write(hashed)
    salt= open(salt_file,"rb").read()
    pwd= simple_input("Enter Master Password: ")
    stored_hash= open(master_file).read()
    if hashlib.sha256(pwd.encode()).hexdigest() != stored_hash:
        messagebox.showerror("Access Denied","Incorrect Master Password")
        exit()
    return derive_key(pwd,salt)

def simple_input(title):
    win= tk.Toplevel()
    win.title(title[:-2])
    win.geometry("300x120")
    tk.Label(win, text=title).pack(pady=5)
    entry= tk.Entry(win, show="*")
    entry.pack(pady=5)
    result = []

    def submit():
        result.append(entry.get())
        win.destroy()

    tk.Button(win, text="Submit",command=submit).pack()
    win.wait_window()
    return result[0]

conn= sqlite3.connect(db_file)
cursor= conn.cursor()
cursor.execute('''
create table if not exists passwords(
               id integer primary key autoincrement,
               site text,
               username text,
               password blob)
''')
conn.commit()

def calcentropy(passwd):
    cs = 0
    if any(c.islower() for c in passwd): cs+=26
    if any(c.isupper() for c in passwd): cs+=26
    if any(c.isdigit() for c in passwd): cs+=10
    if any(c in string.punctuation for c in passwd): cs+=len(string.punctuation)
    if cs==0: return 0

    import math
    return round(len(passwd)*math.log2(cs),2)

def evalstrength(passwd):
    score=0
    if len(passwd) >= 8: score += 1
    if any(c.islower() for c in passwd): score += 1
    if any(c.isupper() for c in passwd): score += 1
    if any(c.isdigit() for c in passwd): score += 1
    if any(c in string.punctuation for c in passwd): score += 1
    return score

def genpasswd(length=12, symbols=True):
    chars= string.ascii_letters + string.digits
    if symbols:
        chars += string.punctuation
    return ''.join(secrets.choice(chars) for i in range(length))

def savepasswd():
    site= site_entry.get()
    user= user_entry.get()
    pwd= vault_pass.get()
    encry= fernet.encrypt(pwd.encode())
    cursor.execute("insert into passwords(site,username,password) values(?,?,?)",(site,user,encry))
    conn.commit()
    refresh_table()
    messagebox.showinfo("Saved","Password Encrypted and Stored Successfully!")

def refresh_table():
    for r in tree.get_children():
        tree.delete(r)
    cursor.execute("select id,site,username from passwords")
    for r in cursor.fetchall():
        tree.insert("","end",values=r)

def viewpasswd():
    selected= tree.focus()
    if not selected:
        return
    item= tree.item(selected)["values"]
    cursor.execute("select password from passwords where id=?", (item[0],))
    encry= cursor.fetchone()[0]
    decry= fernet.decrypt(encry).decode()
    messagebox.showinfo("Decrypted Password",decry)

def deletepasswd():
    select= tree.focus()
    if not select:
        return
    item= tree.item(select)["values"]
    cursor.execute("delete from passwords where id=?", (item[0],))
    conn.commit()
    refresh_table()

def searchpasswd():
    keyw= search_entry.get()
    for r in tree.get_children():
        tree.delete(r)
    cursor.execute("select id, site, username from passwords where site like ?", ('%'+keyw+'%',))
    for r in cursor.fetchall():
        tree.insert("","end",values=r)

root= tk.Tk()
root.withdraw()

key= setup_master()
fernet= Fernet(key)

root.deiconify()
root.title("Secure Password Vault System")
root.geometry("700x550")

tabs= ttk.Notebook(root)

#-------Strength Tab--------
tab1= ttk.Frame(tabs)
tabs.add(tab1, text="Strength Checker")

strength_entry= tk.Entry(tab1, width=30)
strength_entry.pack(pady=10)

def check_strength():
    pwd= strength_entry.get()
    score= evalstrength(pwd)
    entropy= calcentropy(pwd)
    messagebox.showinfo("Password Analysis",f"Strength Score: {score}/5\nEntropy: {entropy} bits")

tk.Button(tab1, text="Analyse",command=check_strength).pack()

#-------Generator Tab---------
tab2= ttk.Frame(tabs)
tabs.add(tab2, text="Generator")

length_entry= tk.Entry(tab2)
length_entry.insert(0,"12")
length_entry.pack(pady=5)

symbol_var= tk.BooleanVar(value=True)
tk.Checkbutton(tab2, text="Include Symbols", variable=symbol_var).pack()

genoutput= tk.Entry(tab2, width=30)
genoutput.pack(pady=5)

def genui():
    pwd= genpasswd(int(length_entry.get()), symbol_var.get())
    genoutput.delete(0,tk.END)
    genoutput.insert(0,pwd)

tk.Button(tab2, text="Generate", command=genui).pack()

#----------Vault Tab----------
tab3= ttk.Frame(tabs)
tabs.add(tab3, text="Vault Manager")

site_entry= tk.Entry(tab3)
site_entry.insert(0, "Website")
site_entry.pack()

user_entry= tk.Entry(tab3)
user_entry.insert(0, "Username")
user_entry.pack()

vault_pass= tk.Entry(tab3)
vault_pass.pack()

tk.Button(tab3, text="Save", command=savepasswd).pack(pady=5)

search_entry= tk.Entry(tab3)
search_entry.pack()
tk.Button(tab3, text="Search", command=searchpasswd).pack()

tree= ttk.Treeview(tab3, columns=("ID","Site","Username"),show="headings")
tree.heading("ID", text="ID")
tree.heading("Site", text="Site")
tree.heading("Username", text="Username")
tree.pack(pady=10)

tk.Button(tab3, text="View", command= viewpasswd).pack()
tk.Button(tab3, text="Delete", command=deletepasswd).pack()

tabs.pack(expand=1, fill="both")
refresh_table()
root.mainloop()
