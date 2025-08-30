import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
import os
import base64
import hashlib
import secrets
import shutil
import threading
import time
import re # Import pour les expressions régulières

from cryptography.fernet import Fernet, InvalidToken

# --- Constantes ---
PBKDF2_ITERATIONS = 100000
KEY_LENGTH = 32
SALT_LENGTH = 16
CHUNK_SIZE = 64 * 1024 # 64 KB

# --- Fonctions utilitaires de cryptographie ---
def generer_sel():
    """Génère un sel aléatoire pour la dérivation de clé."""
    return secrets.token_bytes(SALT_LENGTH)

def deriver_cle(mot_de_passe: str, sel: bytes) -> bytes:
    """Dérive une clé à partir du mot de passe et du sel."""
    return hashlib.pbkdf2_hmac(
        'sha256',
        mot_de_passe.encode(),
        sel,
        PBKDF2_ITERATIONS,
        dklen=KEY_LENGTH
    )

# --- Nouvelle fonction pour évaluer la force du mot de passe ---
def evaluer_force_mot_de_passe(mdp: str) -> str:
    """
    Évalue la force d'un mot de passe.
    Retourne 'Très faible', 'Faible', 'Moyen', 'Fort', 'Très fort'.
    """
    score = 0
    commentaires = []

    # 1. Longueur
    longueur = len(mdp)
    if longueur >= 12:
        score += 3
        commentaires.append("Longueur suffisante")
    elif longueur >= 8:
        score += 2
        commentaires.append("Longueur correcte")
    else:
        score += 1
        commentaires.append("Longueur insuffisante")

    # 2. Diversité des caractères
    has_lowercase = bool(re.search(r'[a-z]', mdp))
    has_uppercase = bool(re.search(r'[A-Z]', mdp))
    has_digit = bool(re.search(r'\d', mdp))
    has_symbol = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>/?\\|`~]', mdp))

    char_types = sum([has_lowercase, has_uppercase, has_digit, has_symbol])

    if char_types >= 4:
        score += 4
        commentaires.append("Diversité de caractères élevée")
    elif char_types == 3:
        score += 3
        commentaires.append("Bonne diversité de caractères")
    elif char_types == 2:
        score += 2
        commentaires.append("Faible diversité de caractères")
    else:
        score += 1
        commentaires.append("Très faible diversité de caractères")

    # 3. Bonus pour des combinaisons spécifiques (optionnel, mais améliore la pertinence)
    if longueur >= 12 and char_types >= 3:
        score += 2 # Bonus pour combinaison longueur/diversité

    # Définir le niveau de force
    if score >= 10:
        force = "Très fort"
    elif score >= 8:
        force = "Fort"
    elif score >= 5:
        force = "Moyen"
    elif score >= 3:
        force = "Faible"
    else:
        force = "Très faible"

    # Optionnel: Retourner aussi les commentaires pour une info plus détaillée si besoin
    # return force, commentaires
    return force


# --- Nouvelle classe pour la fenêtre de progression ---
class ProgressWindow(tk.Toplevel):
    def __init__(self, parent, title="Progression", message="Veuillez patienter..."):
        super().__init__(parent)
        self.title(title)
        self.transient(parent)
        self.grab_set()
        self.resizable(False, False)

        self.label = ttk.Label(self, text=message, padding=10)
        self.label.pack(pady=5)

        self.progressbar = ttk.Progressbar(self, orient="horizontal", length=300, mode="determinate")
        self.progressbar.pack(pady=10, padx=10)

        self.progress_text = ttk.Label(self, text="0%")
        self.progress_text.pack(pady=5)

        self.update_idletasks()
        self.center_window(parent)

    def center_window(self, parent):
        self.update_idletasks()
        parent_x = parent.winfo_x()
        parent_y = parent.winfo_y()
        parent_width = parent.winfo_width()
        parent_height = parent.winfo_height()

        win_width = self.winfo_width()
        win_height = self.winfo_height()

        x = parent_x + (parent_width // 2) - (win_width // 2)
        y = parent_y + (parent_height // 2) - (win_height // 2)

        self.geometry(f'+{x}+{y}')

    def update_progress(self, value, max_value, stage_message=""):
        self.progressbar['maximum'] = max_value
        self.progressbar['value'] = value
        percentage = (value / max_value) * 100 if max_value > 0 else 0
        self.progress_text.config(text=f"{int(percentage)}% {stage_message}")
        self.update_idletasks()

    def set_message(self, message):
        self.label.config(text=message)
        self.update_idletasks()

    def destroy_window(self):
        self.destroy()

# --- Fonction générique pour la lecture/écriture avec progression ---
def process_file_with_progress(file_path, mode, data=None, progress_window=None, message_prefix=""):
    """
    Lit ou écrit un fichier par blocs et met à jour la progression.
    mode: 'rb' pour lecture, 'wb' pour écriture.
    data: les données à écrire si mode est 'wb'.
    """
    total_processed = 0
    file_size = os.path.getsize(file_path) if mode == 'rb' else len(data)

    if mode == 'rb':
        file_obj = open(file_path, mode)
        all_content = b""
        try:
            while True:
                chunk = file_obj.read(CHUNK_SIZE)
                if not chunk:
                    break
                all_content += chunk
                total_processed += len(chunk)
                if progress_window:
                    progress_window.update_progress(total_processed, file_size, f"{message_prefix} Lecture...")
        finally:
            file_obj.close()
        return all_content
    elif mode == 'wb':
        file_obj = open(file_path, mode)
        try:
            for i in range(0, len(data), CHUNK_SIZE):
                chunk = data[i:i + CHUNK_SIZE]
                file_obj.write(chunk)
                total_processed += len(chunk)
                if progress_window:
                    progress_window.update_progress(total_processed, file_size, f"{message_prefix} Écriture...")
        finally:
            file_obj.close()
    else:
        raise ValueError("Mode de fichier non supporté. Utilisez 'rb' ou 'wb'.")


# --- Fonctions de chiffrement/déchiffrement avec mise à jour de progression ---

def _chiffrer_fichier_thread(chemin_fichier, mot_de_passe, supprimer_original, progress_window, callback):
    """Fonction de chiffrement exécutée dans un thread séparé."""
    try:
        progress_window.set_message(f"Préparation du chiffrement de '{os.path.basename(chemin_fichier)}'...")
        sel = generer_sel()
        cle_derivee = deriver_cle(mot_de_passe, sel)
        cle_base64 = base64.urlsafe_b64encode(cle_derivee)
        cipher_suite = Fernet(cle_base64)

        nom_fichier = os.path.basename(chemin_fichier)
        dossier_sortie = os.path.join(os.path.dirname(chemin_fichier), f"secure_{nom_fichier}")

        # Lecture du contenu original
        progress_window.set_message(f"Lecture du fichier original '{nom_fichier}'...")
        contenu = process_file_with_progress(chemin_fichier, 'rb', progress_window=progress_window, message_prefix="Chiffrement")

        # Chiffrement du contenu
        progress_window.set_message(f"Chiffrement en cours de '{nom_fichier}'...")
        progress_window.update_progress(1, 2, "Chiffrement du contenu...")
        contenu_chiffre = cipher_suite.encrypt(contenu)
        time.sleep(0.5)

        # Création du dossier de sortie
        os.makedirs(dossier_sortie, exist_ok=True)
        fichier_chiffre_path = os.path.join(dossier_sortie, nom_fichier + ".bin")
        fichier_sel_path = os.path.join(dossier_sortie, nom_fichier + ".sel")

        # Écriture du fichier chiffré
        progress_window.set_message(f"Écriture du fichier chiffré pour '{nom_fichier}'...")
        process_file_with_progress(fichier_chiffre_path, 'wb', data=contenu_chiffre, progress_window=progress_window, message_prefix="Chiffrement")

        # Écriture du sel (petit, pas besoin de progression par bloc)
        with open(fichier_sel_path, 'wb') as f_out_sel:
            f_out_sel.write(sel)

        if supprimer_original:
            if messagebox.askyesno("Confirmation de suppression", f"Êtes-vous sûr de vouloir SUPPRIMER DÉFINITIVEMENT le fichier original '{os.path.basename(chemin_fichier)}' ?"):
                os.remove(chemin_fichier)
                callback("success", f"Fichier chiffré dans '{dossier_sortie}'. Fichier original supprimé.")
            else:
                callback("success", f"Fichier chiffré dans '{dossier_sortie}'. Suppression de l'original annulée.")
        else:
            callback("success", f"Fichier chiffré dans '{dossier_sortie}'. Le fichier original n'a pas été supprimé.")

    except PermissionError:
        callback("error", f"Erreur de permission : Vérifiez les droits d'accès pour '{os.path.basename(chemin_fichier)}' ou le dossier de destination.")
    except Exception as e:
        # Nettoyer les fichiers partiels en cas d'erreur avant le succès complet
        if 'dossier_sortie' in locals() and os.path.exists(dossier_sortie):
            if os.path.exists(fichier_chiffre_path): os.remove(fichier_chiffre_path)
            if os.path.exists(fichier_sel_path): os.remove(fichier_sel_path)
            if not os.listdir(dossier_sortie): os.rmdir(dossier_sortie)
        callback("error", f"Erreur inattendue lors du chiffrement : {e}")
    finally:
        progress_window.destroy_window()

def chiffrer_fichier_ui():
    """Lance le processus de chiffrement via l'interface utilisateur, avec barre de progression."""
    chemin_fichier = filedialog.askopenfilename(title="Choisir un fichier à chiffrer")
    if not chemin_fichier:
        messagebox.showinfo("Annulé", "Opération de chiffrement annulée.")
        return

    if not os.path.exists(chemin_fichier):
        messagebox.showerror("Erreur", f"Le fichier '{chemin_fichier}' n'existe pas.")
        return
    if not os.path.isfile(chemin_fichier):
        messagebox.showerror("Erreur", f"'{chemin_fichier}' n'est pas un fichier valide.")
        return

    # --- Modification ici pour la vérification de la force du mot de passe ---
    mot_de_passe = ""
    while True:
        mot_de_passe = simpledialog.askstring("Mot de passe", "Entrez un mot de passe :", show="*")
        if not mot_de_passe:
            messagebox.showinfo("Annulé", "Opération de chiffrement annulée (mot de passe non saisi).")
            return

        force_mdp = evaluer_force_mot_de_passe(mot_de_passe)
        
        if force_mdp in ["Très faible", "Faible"]:
            reponse = messagebox.askyesno(
                "Mot de passe faible",
                f"La force de ce mot de passe est : {force_mdp}.\n"
                "Un mot de passe plus fort est recommandé pour une meilleure sécurité.\n\n"
                "Voulez-vous quand même utiliser ce mot de passe ?\n"
                "(Non pour saisir un nouveau, Oui pour continuer)"
            )
            if reponse:
                break
            else:
                continue
        elif force_mdp == "Moyen":
            reponse = messagebox.askyesno(
                "Mot de passe de force moyenne",
                f"La force de ce mot de passe est : {force_mdp}.\n"
                "Un mot de passe plus fort est conseillé.\n\n"
                "Voulez-vous quand même utiliser ce mot de passe ?\n"
                "(Non pour saisir un nouveau, Oui pour continuer)"
            )
            if reponse:
                break
            else:
                continue
        else: # Fort ou Très fort
            messagebox.showinfo("Mot de passe fort", f"La force de ce mot de passe est : {force_mdp}. C'est une bonne sécurité !")
            break
    # --- Fin de la modification ---

    supprimer_original = supprimer_original_var.get()

    progress_win = ProgressWindow(fenetre, title="Chiffrement en cours", message="Préparation du chiffrement...")
    progress_win.progressbar['mode'] = 'determinate'

    thread = threading.Thread(target=_chiffrer_fichier_thread,
                              args=(chemin_fichier, mot_de_passe, supprimer_original, progress_win,
                                    lambda status, msg: fenetre.after(0, lambda: _post_operation_callback(status, msg))))
    thread.start()


def _dechiffrer_fichier_thread(chemin_fichier_chiffre, mot_de_passe, progress_window, callback):
    """Fonction de déchiffrement exécutée dans un thread séparé."""
    try:
        dossier_secure = os.path.dirname(chemin_fichier_chiffre)
        nom_base = os.path.basename(chemin_fichier_chiffre).replace(".bin", "")
        chemin_sel = os.path.join(dossier_secure, nom_base + ".sel")

        if not os.path.exists(chemin_sel):
            callback("error", f"Fichier de sel introuvable : '{chemin_sel}'. Assurez-vous que le fichier '.sel' correspondant est dans le même dossier que le fichier '.bin'.")
            return

        progress_window.set_message(f"Lecture du sel pour '{nom_base}'...")
        with open(chemin_sel, 'rb') as f:
            sel = f.read()
        time.sleep(0.1)

        cle_derivee = deriver_cle(mot_de_passe, sel)
        cle_base64 = base64.urlsafe_b64encode(cle_derivee)
        cipher_suite = Fernet(cle_base64)

        # Lecture du fichier chiffré
        progress_window.set_message(f"Lecture du fichier chiffré '{nom_base}.bin'...")
        all_chunks_encrypted = process_file_with_progress(chemin_fichier_chiffre, 'rb', progress_window=progress_window, message_prefix="Déchiffrement")

        # Déchiffrement du contenu
        progress_window.set_message(f"Déchiffrement en cours de '{nom_base}.bin'...")
        try:
            progress_window.update_progress(1, 2, "Déchiffrement du contenu...")
            contenu_dechiffre = cipher_suite.decrypt(all_chunks_encrypted)
            time.sleep(0.5)
        except InvalidToken:
            callback("error", "Échec du déchiffrement : Mot de passe incorrect ou fichier chiffré corrompu.")
            return

        # Écriture du fichier déchiffré
        chemin_restauration_originale = os.path.dirname(dossier_secure)
        chemin_fichier_original_restaure = os.path.join(chemin_restauration_originale, nom_base)

        progress_window.set_message(f"Écriture du fichier restauré '{nom_base}'...")
        process_file_with_progress(chemin_fichier_original_restaure, 'wb', data=contenu_dechiffre, progress_window=progress_window, message_prefix="Déchiffrement")

        # Suppression du dossier sécurisé
        shutil.rmtree(dossier_secure)
        callback("success", f"Fichier restauré à '{chemin_fichier_original_restaure}'. Dossier sécurisé supprimé.")

    except PermissionError:
        callback("error", f"Erreur de permission : Vérifiez les droits d'accès.")
    except Exception as e:
        callback("error", f"Erreur inattendue lors du déchiffrement : {e}")
    finally:
        progress_window.destroy_window()

def dechiffrer_fichier_ui():
    """Lance le processus de déchiffrement via l'interface utilisateur, avec barre de progression."""
    chemin_fichier_chiffre = filedialog.askopenfilename(filetypes=[("Fichiers chiffrés", "*.bin")], title="Choisir un fichier .bin")
    if not chemin_fichier_chiffre:
        messagebox.showinfo("Annulé", "Opération de déchiffrement annulée.")
        return

    if not os.path.exists(chemin_fichier_chiffre):
        messagebox.showerror("Erreur", f"Le fichier chiffré '{chemin_fichier_chiffre}' n'existe pas.")
        return
    if not os.path.isfile(chemin_fichier_chiffre):
        messagebox.showerror("Erreur", "Veuillez sélectionner un fichier valide avec l'extension '.bin'.")
        return

    mot_de_passe = simpledialog.askstring("Mot de passe", "Entrez le mot de passe :", show="*")
    if not mot_de_passe:
        messagebox.showinfo("Annulé", "Opération de déchiffrement annulée (mot de passe non saisi).")
        return

    progress_win = ProgressWindow(fenetre, title="Déchiffrement en cours", message="Préparation du déchiffrement...")
    progress_win.progressbar['mode'] = 'determinate'

    thread = threading.Thread(target=_dechiffrer_fichier_thread,
                              args=(chemin_fichier_chiffre, mot_de_passe, progress_win,
                                    lambda status, msg: fenetre.after(0, lambda: _post_operation_callback(status, msg))))
    thread.start()

def _post_operation_callback(status, message):
    """Fonction de rappel exécutée dans le thread principal après une opération."""
    if status == "success":
        messagebox.showinfo("Succès", message)
    else:
        messagebox.showerror("Erreur", message)

# --- UI principale ---
fenetre = tk.Tk()
fenetre.title("Notes Sécurisées")

s = ttk.Style()
s.theme_use('clam')

frame = ttk.Frame(fenetre, padding=20)
frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

titre = ttk.Label(frame, text="Gestion des Notes Sécurisées", font=("Helvetica", 16, "bold"))
titre.grid(column=0, row=0, columnspan=2, pady=15)

supprimer_original_var = tk.BooleanVar()
case_supprimer_original = ttk.Checkbutton(frame, text="Supprimer l'original après chiffrement", variable=supprimer_original_var)
case_supprimer_original.grid(column=0, row=1, columnspan=2, padx=10, pady=5, sticky="w")

bouton_chiffrer = ttk.Button(frame, text="🔒 Chiffrer un fichier", command=chiffrer_fichier_ui)
bouton_chiffrer.grid(column=0, row=2, padx=10, pady=10, sticky="ew")

bouton_dechiffrer = ttk.Button(frame, text="🔓 Déchiffrer un fichier", command=dechiffrer_fichier_ui)
bouton_dechiffrer.grid(column=1, row=2, padx=10, pady=10, sticky="ew")

fenetre.columnconfigure(0, weight=1)
fenetre.rowconfigure(0, weight=1)
frame.columnconfigure(0, weight=1)
frame.columnconfigure(1, weight=1)
frame.rowconfigure(0, weight=0)
frame.rowconfigure(1, weight=0)
frame.rowconfigure(2, weight=0)

fenetre.mainloop()