import csv
import os
import shutil
import time
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

import cv2
import numpy as np
from Crypto.Cipher import DES
from Crypto.Util.Padding import unpad


# ==========================================================
# PROJECT PATHS
# ==========================================================

BASE_DIR = Path(__file__).resolve().parent
BIOMETRIC_DIR = BASE_DIR / "biometric_data"
CRYPTO_DIR = BASE_DIR / "crypto_data"
LOG_DIR = BASE_DIR / "logs"
TEST_IMAGES_DIR = BASE_DIR / "test_images"

FACE_SAMPLES_DIR = BIOMETRIC_DIR / "face_samples"
MODEL_PATH = BIOMETRIC_DIR / "lbph_face_model.yml"
PROFILE_PATH = BIOMETRIC_DIR / "profile.txt"

ENCRYPTED_FILE_PATH = CRYPTO_DIR / "secure_message.close"
KEY_FILE_PATH = CRYPTO_DIR / "des_key.txt"
DECRYPTED_OUTPUT_PATH = CRYPTO_DIR / "decrypted_message.open"

AUTH_LOG_PATH = LOG_DIR / "authentication.csv"

# LBPH returns a distance rather than a percentage.
# Lower values indicate a better match.
MATCH_THRESHOLD = 65.0

# Webcam authentication requires several valid frames
# instead of accepting a match from only one frame.
REQUIRED_CONSECUTIVE_MATCHES = 5

# Number of face images captured during enrollment.
ENROLLMENT_SAMPLE_COUNT = 30


# ==========================================================
# SUPPORT FUNCTIONS
# ==========================================================

def prepare_directories():
    """Create all directories needed by the application."""
    for directory in (
        BIOMETRIC_DIR,
        CRYPTO_DIR,
        LOG_DIR,
        TEST_IMAGES_DIR,
        FACE_SAMPLES_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)

    if not AUTH_LOG_PATH.exists():
        with AUTH_LOG_PATH.open("w", newline="", encoding="utf-8") as log_file:
            writer = csv.writer(log_file)
            writer.writerow(
                [
                    "timestamp",
                    "method",
                    "result",
                    "confidence_distance",
                    "details",
                ]
            )


def get_face_detector():
    """Load OpenCV's frontal-face Haar Cascade detector."""
    cascade_path = cv2.data.haarcascades + "haarcascade_frontalface_default.xml"

    detector = cv2.CascadeClassifier(cascade_path)

    if detector.empty():
        raise RuntimeError("The OpenCV face detector could not be loaded.")

    return detector


def detect_largest_face(gray_image, detector):
    """
    Detect faces and return the largest face area.

    Selecting the largest face reduces the chance of authenticating
    a person standing far behind the main user.
    """
    faces = detector.detectMultiScale(
        gray_image,
        scaleFactor=1.2,
        minNeighbors=5,
        minSize=(100, 100),
    )

    if len(faces) == 0:
        return None

    return max(faces, key=lambda item: item[2] * item[3])


def normalize_face(face_image):
    """Resize and equalize a face image for consistent recognition."""
    resized = cv2.resize(face_image, (200, 200))
    equalized = cv2.equalizeHist(resized)
    return equalized


def log_authentication(method, result, distance="", details=""):
    """Write an authentication attempt to the audit log."""
    prepare_directories()

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with AUTH_LOG_PATH.open("a", newline="", encoding="utf-8") as log_file:
        writer = csv.writer(log_file)
        writer.writerow([timestamp, method, result, distance, details])


def model_is_available():
    """Return True when a trained biometric model exists."""
    return MODEL_PATH.exists()


def load_recognizer():
    """Load the saved LBPH face-recognition model."""
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "No biometric model was found. Enroll a face first."
        )

    recognizer = cv2.face.LBPHFaceRecognizer_create()
    recognizer.read(str(MODEL_PATH))
    return recognizer


def train_face_model():
    """Train an LBPH model from all captured face samples."""
    sample_paths = sorted(FACE_SAMPLES_DIR.glob("*.jpg"))

    if not sample_paths:
        raise RuntimeError("No enrollment face samples were found.")

    training_faces = []
    labels = []

    for sample_path in sample_paths:
        image = cv2.imread(str(sample_path), cv2.IMREAD_GRAYSCALE)

        if image is None:
            continue

        training_faces.append(normalize_face(image))
        labels.append(1)

    if len(training_faces) < 10:
        raise RuntimeError(
            "Insufficient valid face samples were available for training."
        )

    recognizer = cv2.face.LBPHFaceRecognizer_create()
    recognizer.train(training_faces, np.array(labels))
    recognizer.write(str(MODEL_PATH))


# ==========================================================
# DES DECRYPTION
# ==========================================================

def decrypt_secure_message():
    """
    Load the DES key only after biometric authentication succeeds,
    decrypt the ciphertext, and return the readable message.
    """
    if not ENCRYPTED_FILE_PATH.exists():
        raise FileNotFoundError(
            f"Encrypted message not found:\n{ENCRYPTED_FILE_PATH}"
        )

    if not KEY_FILE_PATH.exists():
        raise FileNotFoundError(
            f"DES key file not found:\n{KEY_FILE_PATH}"
        )

    hex_key = KEY_FILE_PATH.read_text(encoding="utf-8").strip()

    if len(hex_key) != 16:
        raise ValueError(
            "The DES key must contain exactly 16 hexadecimal characters."
        )

    try:
        key_bytes = bytes.fromhex(hex_key)
    except ValueError as error:
        raise ValueError("The DES key is not valid hexadecimal.") from error

    encrypted_bytes = ENCRYPTED_FILE_PATH.read_bytes()

    cipher = DES.new(key_bytes, DES.MODE_ECB)
    padded_plaintext = cipher.decrypt(encrypted_bytes)

    try:
        plaintext_bytes = unpad(padded_plaintext, DES.block_size)
    except ValueError as error:
        raise ValueError(
            "Decryption failed. The key may not match the encrypted file."
        ) from error

    plaintext = plaintext_bytes.decode("utf-8")

    DECRYPTED_OUTPUT_PATH.write_text(plaintext, encoding="utf-8")

    return plaintext


# ==========================================================
# PROFESSIONAL TKINTER APPLICATION
# ==========================================================

class BiometricSecurityApp:
    def __init__(self, root):
        self.root = root
        self.root.title("AegisVault | Biometric DES Security System")
        self.root.geometry("1050x700")
        self.root.minsize(900, 620)
        self.root.configure(bg="#07111f")

        prepare_directories()

        self.background = "#07111f"
        self.panel = "#0d1b2a"
        self.panel_secondary = "#12263a"
        self.primary = "#2dd4bf"
        self.success = "#22c55e"
        self.warning = "#f59e0b"
        self.danger = "#ef4444"
        self.text_primary = "#e5edf7"
        self.text_secondary = "#93a4b8"

        self.status_var = tk.StringVar()
        self.status_var.set("System ready")

        self.create_interface()
        self.refresh_system_status()

    def create_interface(self):
        header = tk.Frame(self.root, bg=self.background)
        header.pack(fill="x", padx=35, pady=(25, 10))

        logo_label = tk.Label(
            header,
            text="AEGISVAULT",
            font=("DejaVu Sans", 24, "bold"),
            fg=self.primary,
            bg=self.background,
        )
        logo_label.pack(anchor="w")

        subtitle = tk.Label(
            header,
            text="Biometric-Controlled DES Decryption Platform",
            font=("DejaVu Sans", 11),
            fg=self.text_secondary,
            bg=self.background,
        )
        subtitle.pack(anchor="w", pady=(3, 0))

        divider = tk.Frame(self.root, bg="#1f3448", height=1)
        divider.pack(fill="x", padx=35, pady=(5, 20))

        body = tk.Frame(self.root, bg=self.background)
        body.pack(fill="both", expand=True, padx=35, pady=(0, 20))

        left_panel = tk.Frame(
            body,
            bg=self.panel,
            highlightbackground="#1d3852",
            highlightthickness=1,
        )
        left_panel.pack(side="left", fill="both", expand=True, padx=(0, 12))

        right_panel = tk.Frame(
            body,
            bg=self.panel,
            width=340,
            highlightbackground="#1d3852",
            highlightthickness=1,
        )
        right_panel.pack(side="right", fill="y", padx=(12, 0))
        right_panel.pack_propagate(False)

        self.create_left_panel(left_panel)
        self.create_right_panel(right_panel)

        footer = tk.Frame(self.root, bg="#081827", height=42)
        footer.pack(fill="x", side="bottom")
        footer.pack_propagate(False)

        status_dot = tk.Label(
            footer,
            text="●",
            font=("DejaVu Sans", 12),
            fg=self.success,
            bg="#081827",
        )
        status_dot.pack(side="left", padx=(35, 8))

        status_label = tk.Label(
            footer,
            textvariable=self.status_var,
            font=("DejaVu Sans", 10),
            fg=self.text_secondary,
            bg="#081827",
        )
        status_label.pack(side="left")

        footer_title = tk.Label(
            footer,
            text="Information Security Laboratory",
            font=("DejaVu Sans", 9),
            fg="#64748b",
            bg="#081827",
        )
        footer_title.pack(side="right", padx=35)

    def create_left_panel(self, parent):
        title = tk.Label(
            parent,
            text="Secure Access Console",
            font=("DejaVu Sans", 18, "bold"),
            fg=self.text_primary,
            bg=self.panel,
        )
        title.pack(anchor="w", padx=28, pady=(28, 5))

        description = tk.Label(
            parent,
            text=(
                "Authenticate your identity before access to the protected "
                "DES-encrypted message is granted."
            ),
            font=("DejaVu Sans", 10),
            fg=self.text_secondary,
            bg=self.panel,
            justify="left",
            wraplength=550,
        )
        description.pack(anchor="w", padx=28, pady=(0, 24))

        button_container = tk.Frame(parent, bg=self.panel)
        button_container.pack(fill="x", padx=28)

        self.create_action_button(
            button_container,
            "01   Enroll Authorized Face",
            self.enroll_face,
            self.primary,
        ).pack(fill="x", pady=7)

        self.create_action_button(
            button_container,
            "02   Authenticate with Webcam",
            self.authenticate_webcam,
            self.success,
        ).pack(fill="x", pady=7)

        self.create_action_button(
            button_container,
            "03   Authenticate with Image",
            self.authenticate_image,
            "#60a5fa",
        ).pack(fill="x", pady=7)

        self.create_action_button(
            button_container,
            "04   View Authentication Log",
            self.show_authentication_log,
            self.warning,
        ).pack(fill="x", pady=7)

        self.create_action_button(
            button_container,
            "05   Reset Biometric Enrollment",
            self.reset_enrollment,
            self.danger,
        ).pack(fill="x", pady=7)

        notice_frame = tk.Frame(
            parent,
            bg=self.panel_secondary,
            highlightbackground="#1d3852",
            highlightthickness=1,
        )
        notice_frame.pack(fill="x", padx=28, pady=28)

        notice_title = tk.Label(
            notice_frame,
            text="Security Control",
            font=("DejaVu Sans", 11, "bold"),
            fg=self.primary,
            bg=self.panel_secondary,
        )
        notice_title.pack(anchor="w", padx=18, pady=(14, 5))

        notice_text = tk.Label(
            notice_frame,
            text=(
                "The DES key is accessed only after successful biometric "
                "verification. Failed attempts are recorded in the audit log."
            ),
            font=("DejaVu Sans", 9),
            fg=self.text_secondary,
            bg=self.panel_secondary,
            justify="left",
            wraplength=520,
        )
        notice_text.pack(anchor="w", padx=18, pady=(0, 14))

    def create_right_panel(self, parent):
        title = tk.Label(
            parent,
            text="System Status",
            font=("DejaVu Sans", 15, "bold"),
            fg=self.text_primary,
            bg=self.panel,
        )
        title.pack(anchor="w", padx=24, pady=(28, 20))

        self.model_status_label = self.create_status_item(
            parent,
            "Biometric enrollment",
            "Checking...",
        )

        self.cipher_status_label = self.create_status_item(
            parent,
            "Encrypted message",
            "Checking...",
        )

        self.key_status_label = self.create_status_item(
            parent,
            "Protected DES key",
            "Checking...",
        )

        self.audit_status_label = self.create_status_item(
            parent,
            "Audit logging",
            "Checking...",
        )

        separator = tk.Frame(parent, bg="#1f3448", height=1)
        separator.pack(fill="x", padx=24, pady=24)

        architecture_title = tk.Label(
            parent,
            text="Security Workflow",
            font=("DejaVu Sans", 12, "bold"),
            fg=self.text_primary,
            bg=self.panel,
        )
        architecture_title.pack(anchor="w", padx=24)

        architecture = tk.Label(
            parent,
            text=(
                "Biometric Input\n"
                "        ↓\n"
                "Identity Verification\n"
                "        ↓\n"
                "Authorized Key Access\n"
                "        ↓\n"
                "DES Decryption\n"
                "        ↓\n"
                "Secure Message Display"
            ),
            font=("DejaVu Sans Mono", 10),
            fg=self.text_secondary,
            bg=self.panel,
            justify="center",
        )
        architecture.pack(pady=22)

        refresh_button = tk.Button(
            parent,
            text="Refresh Status",
            command=self.refresh_system_status,
            font=("DejaVu Sans", 10, "bold"),
            fg=self.text_primary,
            bg=self.panel_secondary,
            activebackground="#1a3550",
            activeforeground=self.text_primary,
            relief="flat",
            cursor="hand2",
            padx=16,
            pady=9,
        )
        refresh_button.pack(fill="x", padx=24, pady=(5, 20))

    def create_action_button(self, parent, text, command, accent):
        return tk.Button(
            parent,
            text=text,
            command=command,
            anchor="w",
            font=("DejaVu Sans", 11, "bold"),
            fg=self.text_primary,
            bg=self.panel_secondary,
            activebackground="#19334d",
            activeforeground=self.text_primary,
            highlightbackground=accent,
            highlightthickness=1,
            relief="flat",
            cursor="hand2",
            padx=18,
            pady=13,
        )

    def create_status_item(self, parent, title, initial_value):
        container = tk.Frame(parent, bg=self.panel)
        container.pack(fill="x", padx=24, pady=8)

        heading = tk.Label(
            container,
            text=title,
            font=("DejaVu Sans", 9),
            fg=self.text_secondary,
            bg=self.panel,
        )
        heading.pack(anchor="w")

        value = tk.Label(
            container,
            text=initial_value,
            font=("DejaVu Sans", 10, "bold"),
            fg=self.warning,
            bg=self.panel,
        )
        value.pack(anchor="w", pady=(2, 0))

        return value

    def refresh_system_status(self):
        if MODEL_PATH.exists():
            self.model_status_label.config(
                text="ENROLLED",
                fg=self.success,
            )
        else:
            self.model_status_label.config(
                text="NOT ENROLLED",
                fg=self.warning,
            )

        if ENCRYPTED_FILE_PATH.exists():
            self.cipher_status_label.config(
                text="AVAILABLE",
                fg=self.success,
            )
        else:
            self.cipher_status_label.config(
                text="MISSING",
                fg=self.danger,
            )

        if KEY_FILE_PATH.exists():
            self.key_status_label.config(
                text="RESTRICTED",
                fg=self.success,
            )
        else:
            self.key_status_label.config(
                text="MISSING",
                fg=self.danger,
            )

        if AUTH_LOG_PATH.exists():
            self.audit_status_label.config(
                text="ACTIVE",
                fg=self.success,
            )
        else:
            self.audit_status_label.config(
                text="UNAVAILABLE",
                fg=self.danger,
            )

    # ======================================================
    # FACE ENROLLMENT
    # ======================================================

    def enroll_face(self):
        confirmation = messagebox.askyesno(
            "Biometric Enrollment",
            (
                "This will capture 30 face samples using your webcam.\n\n"
                "Sit in good lighting, look directly at the camera and "
                "slightly move your head between frames.\n\nContinue?"
            ),
        )

        if not confirmation:
            return

        self.status_var.set("Opening webcam for biometric enrollment...")

        try:
            detector = get_face_detector()
            camera = cv2.VideoCapture(0)

            if not camera.isOpened():
                raise RuntimeError(
                    "The webcam could not be opened. Check camera permission."
                )

            # Remove older face samples before a new enrollment.
            for sample_path in FACE_SAMPLES_DIR.glob("*.jpg"):
                sample_path.unlink()

            captured_samples = 0
            last_capture_time = 0

            while captured_samples < ENROLLMENT_SAMPLE_COUNT:
                success, frame = camera.read()

                if not success:
                    break

                gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                face = detect_largest_face(gray, detector)

                display_frame = frame.copy()

                if face is not None:
                    x, y, width, height = face

                    cv2.rectangle(
                        display_frame,
                        (x, y),
                        (x + width, y + height),
                        (45, 212, 191),
                        2,
                    )

                    current_time = time.time()

                    if current_time - last_capture_time >= 0.15:
                        face_crop = gray[y:y + height, x:x + width]
                        normalized = normalize_face(face_crop)

                        sample_path = (
                            FACE_SAMPLES_DIR
                            / f"authorized_face_{captured_samples + 1:02d}.jpg"
                        )

                        cv2.imwrite(str(sample_path), normalized)

                        captured_samples += 1
                        last_capture_time = current_time

                cv2.putText(
                    display_frame,
                    f"Samples: {captured_samples}/{ENROLLMENT_SAMPLE_COUNT}",
                    (20, 35),
                    cv2.FONT_HERSHEY_SIMPLEX,
                    0.8,
                    (45, 212, 191),
                    2,
                )

                cv2.putText(
                    display_frame,
                    "Press Q to cancel",
                    (20, 70),
                    cv2.FONT_HERSHEY_SIMPLEX,
                    0.6,
                    (255, 255, 255),
                    1,
                )

                cv2.imshow("AegisVault - Face Enrollment", display_frame)

                if cv2.waitKey(1) & 0xFF == ord("q"):
                    break

            camera.release()
            cv2.destroyAllWindows()

            if captured_samples < 10:
                raise RuntimeError(
                    "Enrollment stopped before enough face samples were captured."
                )

            train_face_model()

            PROFILE_PATH.write_text(
                "Authorized User: Festus Nana Akomanyi\n"
                f"Enrolled: {datetime.now():%Y-%m-%d %H:%M:%S}\n",
                encoding="utf-8",
            )

            log_authentication(
                "Enrollment",
                "SUCCESS",
                "",
                f"{captured_samples} samples captured",
            )

            self.refresh_system_status()
            self.status_var.set("Biometric enrollment completed successfully")

            messagebox.showinfo(
                "Enrollment Successful",
                (
                    f"{captured_samples} face samples were captured.\n\n"
                    "The biometric recognition model has been trained."
                ),
            )

        except Exception as error:
            cv2.destroyAllWindows()

            log_authentication(
                "Enrollment",
                "FAILED",
                "",
                str(error),
            )

            self.status_var.set("Biometric enrollment failed")
            messagebox.showerror("Enrollment Error", str(error))

    # ======================================================
    # WEBCAM AUTHENTICATION
    # ======================================================

    def authenticate_webcam(self):
        if not model_is_available():
            messagebox.showwarning(
                "Enrollment Required",
                "Enroll an authorized face before authentication.",
            )
            return

        self.status_var.set("Live biometric authentication in progress...")

        try:
            detector = get_face_detector()
            recognizer = load_recognizer()

            camera = cv2.VideoCapture(0)

            if not camera.isOpened():
                raise RuntimeError(
                    "The webcam could not be opened. Use image authentication "
                    "or check your camera permissions."
                )

            consecutive_matches = 0
            best_distance = 999.0
            authenticated = False
            start_time = time.time()

            while time.time() - start_time < 25:
                success, frame = camera.read()

                if not success:
                    break

                gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                face = detect_largest_face(gray, detector)
                display_frame = frame.copy()

                status_text = "Searching for authorized face..."
                status_color = (0, 165, 255)

                if face is not None:
                    x, y, width, height = face
                    face_crop = gray[y:y + height, x:x + width]
                    normalized = normalize_face(face_crop)

                    label, distance = recognizer.predict(normalized)
                    best_distance = min(best_distance, distance)

                    if label == 1 and distance <= MATCH_THRESHOLD:
                        consecutive_matches += 1
                        status_text = (
                            f"Identity match "
                            f"{consecutive_matches}/"
                            f"{REQUIRED_CONSECUTIVE_MATCHES}"
                        )
                        status_color = (0, 200, 0)
                    else:
                        consecutive_matches = 0
                        status_text = f"Unauthorized face ({distance:.1f})"
                        status_color = (0, 0, 255)

                    cv2.rectangle(
                        display_frame,
                        (x, y),
                        (x + width, y + height),
                        status_color,
                        2,
                    )

                    cv2.putText(
                        display_frame,
                        f"Distance: {distance:.2f}",
                        (x, max(25, y - 10)),
                        cv2.FONT_HERSHEY_SIMPLEX,
                        0.6,
                        status_color,
                        2,
                    )

                    if (
                        consecutive_matches
                        >= REQUIRED_CONSECUTIVE_MATCHES
                    ):
                        authenticated = True
                        break

                cv2.putText(
                    display_frame,
                    status_text,
                    (20, 35),
                    cv2.FONT_HERSHEY_SIMPLEX,
                    0.7,
                    status_color,
                    2,
                )

                cv2.putText(
                    display_frame,
                    "Press Q to cancel",
                    (20, 70),
                    cv2.FONT_HERSHEY_SIMPLEX,
                    0.6,
                    (255, 255, 255),
                    1,
                )

                cv2.imshow(
                    "AegisVault - Live Authentication",
                    display_frame,
                )

                if cv2.waitKey(1) & 0xFF == ord("q"):
                    break

            camera.release()
            cv2.destroyAllWindows()

            if authenticated:
                log_authentication(
                    "Webcam",
                    "SUCCESS",
                    f"{best_distance:.2f}",
                    "Authorized face verified",
                )

                self.status_var.set(
                    "Identity verified — decrypting secure message"
                )

                self.grant_access("Webcam", best_distance)

            else:
                log_authentication(
                    "Webcam",
                    "FAILED",
                    (
                        f"{best_distance:.2f}"
                        if best_distance < 999
                        else ""
                    ),
                    "Authentication timeout or unauthorized face",
                )

                self.status_var.set("Access denied")

                messagebox.showerror(
                    "Access Denied",
                    (
                        "Biometric authentication was unsuccessful.\n\n"
                        "The DES key and encrypted message remain protected."
                    ),
                )

        except Exception as error:
            cv2.destroyAllWindows()

            log_authentication(
                "Webcam",
                "ERROR",
                "",
                str(error),
            )

            self.status_var.set("Webcam authentication error")
            messagebox.showerror("Authentication Error", str(error))

    # ======================================================
    # IMAGE AUTHENTICATION
    # ======================================================

    def authenticate_image(self):
        if not model_is_available():
            messagebox.showwarning(
                "Enrollment Required",
                "Enroll an authorized face before authentication.",
            )
            return

        image_path = filedialog.askopenfilename(
            title="Select a face image",
            initialdir=str(TEST_IMAGES_DIR),
            filetypes=[
                ("Image files", "*.jpg *.jpeg *.png *.bmp"),
                ("JPEG files", "*.jpg *.jpeg"),
                ("PNG files", "*.png"),
                ("All files", "*.*"),
            ],
        )

        if not image_path:
            return

        self.status_var.set("Analyzing uploaded biometric image...")

        try:
            detector = get_face_detector()
            recognizer = load_recognizer()

            image = cv2.imread(image_path)

            if image is None:
                raise ValueError("The selected image could not be read.")

            gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
            face = detect_largest_face(gray, detector)

            if face is None:
                log_authentication(
                    "Image",
                    "FAILED",
                    "",
                    "No face detected in selected image",
                )

                self.status_var.set("No face detected")

                messagebox.showerror(
                    "Authentication Failed",
                    "No detectable face was found in the selected image.",
                )
                return

            x, y, width, height = face
            face_crop = gray[y:y + height, x:x + width]
            normalized = normalize_face(face_crop)

            label, distance = recognizer.predict(normalized)

            if label == 1 and distance <= MATCH_THRESHOLD:
                log_authentication(
                    "Image",
                    "SUCCESS",
                    f"{distance:.2f}",
                    f"Authorized image: {Path(image_path).name}",
                )

                self.status_var.set(
                    "Image identity verified — decrypting message"
                )

                self.grant_access("Image", distance)

            else:
                log_authentication(
                    "Image",
                    "FAILED",
                    f"{distance:.2f}",
                    f"Unauthorized image: {Path(image_path).name}",
                )

                self.status_var.set("Access denied")

                messagebox.showerror(
                    "Access Denied",
                    (
                        "The selected image did not match the enrolled user.\n\n"
                        f"Recognition distance: {distance:.2f}\n"
                        f"Required maximum: {MATCH_THRESHOLD:.2f}"
                    ),
                )

        except Exception as error:
            log_authentication(
                "Image",
                "ERROR",
                "",
                str(error),
            )

            self.status_var.set("Image authentication error")
            messagebox.showerror("Authentication Error", str(error))

    # ======================================================
    # AUTHORIZED ACCESS
    # ======================================================

    def grant_access(self, method, distance):
        try:
            plaintext = decrypt_secure_message()

            self.show_decrypted_message(
                plaintext,
                method,
                distance,
            )

            self.status_var.set(
                "Access granted — secure message decrypted"
            )

        except Exception as error:
            log_authentication(
                method,
                "DECRYPTION_ERROR",
                f"{distance:.2f}",
                str(error),
            )

            self.status_var.set("Authentication passed, decryption failed")

            messagebox.showerror(
                "Decryption Error",
                (
                    "Biometric authentication succeeded, but the secure "
                    f"message could not be decrypted.\n\n{error}"
                ),
            )

    def show_decrypted_message(self, plaintext, method, distance):
        window = tk.Toplevel(self.root)
        window.title("AegisVault | Authorized Secure Message")
        window.geometry("760x520")
        window.configure(bg=self.background)
        window.transient(self.root)

        heading = tk.Label(
            window,
            text="ACCESS GRANTED",
            font=("DejaVu Sans", 21, "bold"),
            fg=self.success,
            bg=self.background,
        )
        heading.pack(pady=(28, 5))

        authentication_details = tk.Label(
            window,
            text=(
                f"Method: {method}  |  "
                f"Recognition distance: {distance:.2f}"
            ),
            font=("DejaVu Sans", 9),
            fg=self.text_secondary,
            bg=self.background,
        )
        authentication_details.pack(pady=(0, 20))

        message_container = tk.Frame(
            window,
            bg=self.panel,
            highlightbackground="#1d3852",
            highlightthickness=1,
        )
        message_container.pack(
            fill="both",
            expand=True,
            padx=35,
            pady=(0, 20),
        )

        label = tk.Label(
            message_container,
            text="Decrypted Confidential Message",
            font=("DejaVu Sans", 12, "bold"),
            fg=self.primary,
            bg=self.panel,
        )
        label.pack(anchor="w", padx=20, pady=(18, 10))

        text_area = scrolledtext.ScrolledText(
            message_container,
            wrap=tk.WORD,
            font=("DejaVu Sans", 11),
            bg="#081827",
            fg=self.text_primary,
            insertbackground=self.text_primary,
            relief="flat",
            padx=14,
            pady=14,
        )
        text_area.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=(0, 20),
        )

        text_area.insert(tk.END, plaintext)
        text_area.configure(state="disabled")

        close_button = tk.Button(
            window,
            text="Close Secure Session",
            command=window.destroy,
            font=("DejaVu Sans", 10, "bold"),
            fg="#ffffff",
            bg="#1d4ed8",
            activebackground="#2563eb",
            activeforeground="#ffffff",
            relief="flat",
            cursor="hand2",
            padx=18,
            pady=10,
        )
        close_button.pack(pady=(0, 25))

    # ======================================================
    # LOG VIEWER
    # ======================================================

    def show_authentication_log(self):
        prepare_directories()

        log_window = tk.Toplevel(self.root)
        log_window.title("AegisVault | Authentication Audit Log")
        log_window.geometry("900x520")
        log_window.configure(bg=self.background)
        log_window.transient(self.root)

        title = tk.Label(
            log_window,
            text="Authentication Audit Trail",
            font=("DejaVu Sans", 18, "bold"),
            fg=self.text_primary,
            bg=self.background,
        )
        title.pack(anchor="w", padx=30, pady=(25, 5))

        description = tk.Label(
            log_window,
            text=(
                "Successful, failed and error events recorded by the "
                "biometric access-control system."
            ),
            font=("DejaVu Sans", 9),
            fg=self.text_secondary,
            bg=self.background,
        )
        description.pack(anchor="w", padx=30, pady=(0, 15))

        log_text = scrolledtext.ScrolledText(
            log_window,
            wrap=tk.NONE,
            font=("DejaVu Sans Mono", 9),
            bg=self.panel,
            fg=self.text_primary,
            insertbackground=self.text_primary,
            relief="flat",
            padx=12,
            pady=12,
        )
        log_text.pack(
            fill="both",
            expand=True,
            padx=30,
            pady=(0, 25),
        )

        try:
            log_content = AUTH_LOG_PATH.read_text(encoding="utf-8")
        except Exception as error:
            log_content = f"Unable to read audit log:\n{error}"

        log_text.insert(tk.END, log_content)
        log_text.configure(state="disabled")

    # ======================================================
    # RESET
    # ======================================================

    def reset_enrollment(self):
        confirmation = messagebox.askyesno(
            "Reset Biometric Enrollment",
            (
                "This will permanently remove the current face model and "
                "captured enrollment samples.\n\nContinue?"
            ),
        )

        if not confirmation:
            return

        try:
            if FACE_SAMPLES_DIR.exists():
                shutil.rmtree(FACE_SAMPLES_DIR)

            FACE_SAMPLES_DIR.mkdir(parents=True, exist_ok=True)

            if MODEL_PATH.exists():
                MODEL_PATH.unlink()

            if PROFILE_PATH.exists():
                PROFILE_PATH.unlink()

            log_authentication(
                "Enrollment Reset",
                "SUCCESS",
                "",
                "Biometric model and samples removed",
            )

            self.refresh_system_status()
            self.status_var.set("Biometric enrollment reset")

            messagebox.showinfo(
                "Enrollment Reset",
                "The biometric enrollment data has been removed.",
            )

        except Exception as error:
            messagebox.showerror("Reset Error", str(error))


def main():
    prepare_directories()

    root = tk.Tk()
    application = BiometricSecurityApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
