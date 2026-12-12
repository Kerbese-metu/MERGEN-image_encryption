import base64
import io
import math
import secrets
import threading
import time
import tkinter as tk
import zlib
from pathlib import Path
from tkinter import filedialog, ttk

from PIL import Image, ImageOps

from crypto_utils import (
    MAX_CONTAINER_BYTES,
    MAX_IMAGE_BYTES,
    MergenError,
    container_to_png,
    decrypt_image_or_fallback,
    encrypt_image,
    png_to_container,
)


def _jpeg_to_png(source):
    try:
        with Image.open(source) as image:
            if image.format != "JPEG":
                return None
            image.load()
            converted = ImageOps.exif_transpose(image).convert("RGB")
            output = io.BytesIO()
            converted.save(output, format="PNG")
            return output.getvalue()
    except (OSError, Image.DecompressionBombError):
        return None


class MergenApp:
    def __init__(self, root):
        self.root = root
        self.root.title("MERGEN")
        self.root.geometry("1020x650")
        self.root.minsize(820, 540)

        self.style = ttk.Style(root)
        self.style.theme_use("clam")
        self.dark_mode = True
        self.palette = {
            "background": "#202124",
            "foreground": "#eeeeee",
            "field": "#303238",
            "canvas": "#18191b",
        }

        self.encrypt_path = tk.StringVar()
        self.encrypt_key = tk.StringVar()
        self.encrypt_status = tk.StringVar(value="Select an image.")
        self.decrypt_path = tk.StringVar()
        self.decrypt_key = tk.StringVar()
        self.decrypt_status = tk.StringVar(value="Select an encrypted file.")

        self.encrypted_container = None
        self.encrypted_png = None
        self.decrypted_image = None
        self.original_photo = None
        self.encrypted_photo = None
        self.display_photo = None
        self.thumbnail_photo = None
        self.preview_message = "Choose an image to preview it here."
        self.animation_id = None
        self.busy = False

        self._build_ui()
        self._apply_theme()

    def _build_ui(self):
        self.main = ttk.Frame(self.root, padding=12)
        self.main.pack(fill="both", expand=True)
        self.main.columnconfigure(0, weight=1)
        self.main.rowconfigure(1, weight=1)

        header = ttk.Frame(self.main)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        ttk.Label(
            header,
            text="MERGEN image encryption",
            font=("Segoe UI", 14, "bold"),
        ).pack(side="left")
        self.theme_button = ttk.Button(
            header, text="Light mode", command=self._toggle_theme
        )
        self.theme_button.pack(side="right")

        content = ttk.Frame(self.main)
        content.grid(row=1, column=0, sticky="nsew")
        content.columnconfigure(0, weight=1)
        content.rowconfigure(0, weight=1)

        self.preview_canvas = tk.Canvas(
            content,
            width=600,
            height=540,
            highlightthickness=1,
        )
        self.preview_canvas.grid(row=0, column=0, sticky="nsew")
        self.preview_canvas.bind("<Configure>", self._on_preview_resize)

        self.controls = ttk.Frame(content, padding=(14, 0, 0, 0), width=350)
        self.controls.grid(row=0, column=1, sticky="nsew")
        self.controls.grid_propagate(False)
        self.controls.rowconfigure(0, weight=1)

        self.notebook = ttk.Notebook(self.controls)
        self.notebook.grid(row=0, column=0, sticky="nsew")
        self.encrypt_tab = ttk.Frame(self.notebook, padding=12)
        self.decrypt_tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(self.encrypt_tab, text="Encrypt")
        self.notebook.add(self.decrypt_tab, text="Decrypt")
        self._build_encrypt_tab()
        self._build_decrypt_tab()

        ttk.Label(
            self.main,
            text=(
                "Offline: images and keys stay on this computer. "
                "Anyone with a shared key can create or decrypt images."
            ),
            wraplength=950,
        ).grid(row=2, column=0, sticky="w", pady=(10, 0))

        self.thumb_button = ttk.Button(
            self.preview_canvas,
            text="",
            command=self._toggle_preview,
            state="disabled",
        )
        self.thumb_window = self.preview_canvas.create_window(
            0,
            0,
            anchor="se",
            window=self.thumb_button,
            state="hidden",
        )
        self._draw_preview(None, self.preview_message)

    def _build_encrypt_tab(self):
        panel = self.encrypt_tab
        panel.columnconfigure(0, weight=1)

        ttk.Label(panel, text="Image").grid(row=0, column=0, sticky="w")
        ttk.Button(
            panel,
            text="Choose image...",
            command=self._choose_encrypt_image,
        ).grid(row=1, column=0, sticky="ew", pady=(4, 12))

        self.encrypt_name = ttk.Label(
            panel, text="No image selected", wraplength=285
        )
        self.encrypt_name.grid(row=2, column=0, sticky="w", pady=(0, 14))

        ttk.Label(panel, text="Secret key").grid(row=3, column=0, sticky="w")
        key_row = ttk.Frame(panel)
        key_row.grid(row=4, column=0, sticky="ew", pady=(4, 4))
        key_row.columnconfigure(0, weight=1)
        self.encrypt_key_entry = ttk.Entry(
            key_row, textvariable=self.encrypt_key, show="*"
        )
        self.encrypt_key_entry.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.encrypt_key_entry.bind(
            "<Return>", lambda _event: self._encrypt()
        )
        ttk.Button(
            key_row,
            text="Generate",
            command=lambda: self._generate_key(
                self.encrypt_key, self.encrypt_key_entry
            ),
        ).grid(row=0, column=1)

        self.encrypt_key_visible = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            panel,
            text="Show key",
            variable=self.encrypt_key_visible,
            command=lambda: self._toggle_key(
                self.encrypt_key_entry, self.encrypt_key_visible
            ),
        ).grid(row=5, column=0, sticky="w")

        self.encrypt_button = ttk.Button(
            panel, text="Encrypt", command=self._encrypt
        )
        self.encrypt_button.grid(
            row=6, column=0, sticky="ew", pady=(14, 8)
        )
        ttk.Label(
            panel, textvariable=self.encrypt_status, wraplength=290
        ).grid(row=7, column=0, sticky="w", pady=(0, 10))

        self.save_container_button = ttk.Button(
            panel,
            text="Save encrypted .mrg",
            command=self._save_container,
            state="disabled",
        )
        self.save_container_button.grid(
            row=8, column=0, sticky="ew", pady=3
        )
        self.save_png_button = ttk.Button(
            panel,
            text="Save noisy PNG avatar",
            command=self._save_png,
            state="disabled",
        )
        self.save_png_button.grid(row=9, column=0, sticky="ew", pady=3)
        ttk.Label(
            panel,
            text="Keep the .mrg file; profile sites may change PNG pixels.",
            wraplength=290,
        ).grid(row=10, column=0, sticky="w", pady=(10, 0))

    def _build_decrypt_tab(self):
        panel = self.decrypt_tab
        panel.columnconfigure(0, weight=1)

        ttk.Label(panel, text="Encrypted image").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Button(
            panel,
            text="Choose .mrg or PNG...",
            command=self._choose_decrypt_file,
        ).grid(row=1, column=0, sticky="ew", pady=(4, 12))
        self.decrypt_name = ttk.Label(
            panel, text="No file selected", wraplength=285
        )
        self.decrypt_name.grid(row=2, column=0, sticky="w", pady=(0, 14))

        ttk.Label(panel, text="Secret key").grid(row=3, column=0, sticky="w")
        key_row = ttk.Frame(panel)
        key_row.grid(row=4, column=0, sticky="ew", pady=(4, 4))
        key_row.columnconfigure(0, weight=1)
        self.decrypt_key_entry = ttk.Entry(
            key_row, textvariable=self.decrypt_key, show="*"
        )
        self.decrypt_key_entry.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.decrypt_key_entry.bind(
            "<Return>", lambda _event: self._decrypt()
        )
        ttk.Button(
            key_row,
            text="Generate",
            command=lambda: self._generate_key(
                self.decrypt_key, self.decrypt_key_entry
            ),
        ).grid(row=0, column=1)

        self.decrypt_key_visible = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            panel,
            text="Show key",
            variable=self.decrypt_key_visible,
            command=lambda: self._toggle_key(
                self.decrypt_key_entry, self.decrypt_key_visible
            ),
        ).grid(row=5, column=0, sticky="w")

        self.decrypt_button = ttk.Button(
            panel, text="Decrypt", command=self._decrypt
        )
        self.decrypt_button.grid(
            row=6, column=0, sticky="ew", pady=(14, 8)
        )
        ttk.Label(
            panel, textvariable=self.decrypt_status, wraplength=290
        ).grid(row=7, column=0, sticky="w", pady=(0, 10))
        self.save_decrypted_button = ttk.Button(
            panel,
            text="Save original image",
            command=self._save_decrypted,
            state="disabled",
        )
        self.save_decrypted_button.grid(
            row=8, column=0, sticky="ew", pady=3
        )

    def _apply_theme(self):
        if self.dark_mode:
            background = "#202124"
            foreground = "#eeeeee"
            field_background = "#303238"
            canvas_background = "#18191b"
            selected = "#41454b"
        else:
            background = "#f2f2f2"
            foreground = "#202124"
            field_background = "#ffffff"
            canvas_background = "#ffffff"
            selected = "#dedede"

        self.palette = {
            "background": background,
            "foreground": foreground,
            "field": field_background,
            "canvas": canvas_background,
        }
        self.root.configure(bg=background)
        self.style.configure(".", background=background, foreground=foreground)
        self.style.configure("TFrame", background=background)
        self.style.configure(
            "TLabel", background=background, foreground=foreground
        )
        self.style.configure(
            "TButton",
            background=selected,
            foreground=foreground,
            padding=(8, 5),
        )
        self.style.map(
            "TButton",
            background=[("active", field_background)],
        )
        self.style.configure(
            "TEntry",
            fieldbackground=field_background,
            foreground=foreground,
        )
        self.style.configure(
            "TNotebook",
            background=background,
            borderwidth=0,
        )
        self.style.configure(
            "TNotebook.Tab",
            background=selected,
            foreground=foreground,
            padding=(10, 6),
        )
        self.style.map(
            "TNotebook.Tab",
            background=[("selected", field_background)],
        )
        self.preview_canvas.configure(
            bg=canvas_background,
            highlightbackground=selected,
        )
        self.theme_button.configure(
            text="Light mode" if self.dark_mode else "Dark mode"
        )
        self._redraw_current_preview()

    def _toggle_theme(self):
        self.dark_mode = not self.dark_mode
        self._apply_theme()

    def _toggle_key(self, entry, visible):
        entry.configure(show="" if visible.get() else "*")

    def _generate_key(self, variable, entry):
        variable.set(secrets.token_urlsafe(32))
        entry.configure(show="")
        if entry is self.encrypt_key_entry:
            self.encrypt_key_visible.set(True)
        else:
            self.decrypt_key_visible.set(True)
        entry.focus_set()

    def _choose_encrypt_image(self):
        path = filedialog.askopenfilename(
            title="Choose an image",
            filetypes=(
                (
                    "Image files",
                    "*.png *.jpg *.jpeg *.webp *.gif *.bmp *.tif "
                    "*.tiff *.avif *.heic *.heif",
                ),
                ("All files", "*.*"),
            ),
        )
        if not path:
            return

        self.encrypt_path.set(path)
        self.encrypt_name.configure(text=Path(path).name)
        self.encrypted_container = None
        self.encrypted_png = None
        self.save_container_button.configure(state="disabled")
        self.save_png_button.configure(state="disabled")
        self.encrypt_status.set("Ready to encrypt.")
        self.encrypted_photo = None
        self.original_photo = self._load_photo_file(path)
        self.showing_encrypted = False
        if self.original_photo:
            self._show_photo(self.original_photo)
        else:
            self._show_placeholder(
                "Preview unavailable for this format. Encryption still works."
            )
        self._update_thumbnail()

    def _choose_decrypt_file(self):
        path = filedialog.askopenfilename(
            title="Choose an encrypted image",
            filetypes=(("MERGEN files", "*.mrg *.png"), ("All files", "*.*")),
        )
        if not path:
            return

        self.decrypt_path.set(path)
        self.decrypt_name.configure(text=Path(path).name)
        self.decrypted_image = None
        self.save_decrypted_button.configure(state="disabled")
        self.decrypt_status.set("Ready to decrypt.")
        self.original_photo = None
        self.encrypted_photo = self._load_photo_file(path)
        self.showing_encrypted = True
        if self.encrypted_photo:
            self._show_photo(self.encrypted_photo)
        else:
            self._show_placeholder("Encrypted image preview will appear here.")
        self._update_thumbnail()

    def _load_photo_file(self, path):
        try:
            photo = tk.PhotoImage(file=path)
        except tk.TclError:
            png_data = _jpeg_to_png(path)
            if png_data is None:
                return None
            return self._load_photo_data(png_data)
        return self._fit_photo(photo)

    def _load_photo_data(self, image_data):
        try:
            encoded = base64.b64encode(image_data).decode("ascii")
            photo = tk.PhotoImage(data=encoded)
        except tk.TclError:
            png_data = _jpeg_to_png(io.BytesIO(image_data))
            if png_data is None:
                return None
            encoded = base64.b64encode(png_data).decode("ascii")
            try:
                photo = tk.PhotoImage(data=encoded)
            except tk.TclError:
                return None
        return self._fit_photo(photo)

    def _fit_photo(self, photo, max_width=None, max_height=None):
        if max_width is None:
            max_width = max(1, self.preview_canvas.winfo_width() - 24)
        if max_height is None:
            max_height = max(1, self.preview_canvas.winfo_height() - 24)
        scale = max(
            1,
            math.ceil(photo.width() / max_width),
            math.ceil(photo.height() / max_height),
        )
        if scale > 1:
            return photo.subsample(scale, scale)
        return photo

    def _draw_preview(self, photo, message=None):
        self.preview_canvas.delete("preview")
        width = max(1, self.preview_canvas.winfo_width())
        height = max(1, self.preview_canvas.winfo_height())
        if photo:
            self.preview_canvas.create_image(
                width // 2,
                height // 2,
                image=photo,
                tags=("preview",),
            )
            self.display_photo = photo
            self.preview_message = ""
        else:
            self.preview_canvas.create_text(
                width // 2,
                height // 2,
                text=message or self.preview_message,
                width=max(200, width - 40),
                justify="center",
                fill=self.palette["foreground"],
                tags=("preview",),
            )
            self.display_photo = None
            self.preview_message = message or self.preview_message
        self.preview_canvas.tag_raise(self.thumb_window)

    def _show_photo(self, photo):
        self._draw_preview(photo)

    def _show_placeholder(self, message):
        self._draw_preview(None, message)

    def _redraw_current_preview(self):
        if not hasattr(self, "preview_canvas"):
            return
        if self.display_photo:
            self._draw_preview(self.display_photo)
        else:
            self._draw_preview(None, self.preview_message)

    def _compose_wipe(self, old_photo, new_photo, progress):
        width = max(1, self.preview_canvas.winfo_width())
        height = max(1, self.preview_canvas.winfo_height())
        frame = tk.PhotoImage(width=width, height=height)
        frame.put(self.palette["canvas"], to=(0, 0, width, height))

        if old_photo:
            self._copy_photo_region(
                frame, old_photo, width, width, height
            )

        if new_photo:
            reveal_edge = int(width * progress)
            self._copy_photo_region(
                frame, new_photo, reveal_edge, width, height
            )
        return frame

    def _copy_photo_region(self, target, photo, visible_right, width, height):
        x = (width - photo.width()) // 2
        y = (height - photo.height()) // 2
        source_left = max(0, -x)
        source_top = max(0, -y)
        source_right = min(photo.width(), width - x, visible_right - x)
        source_bottom = min(photo.height(), height - y)
        if source_right <= source_left or source_bottom <= source_top:
            return

        target.tk.call(
            str(target),
            "copy",
            str(photo),
            "-from",
            source_left,
            source_top,
            source_right,
            source_bottom,
            "-to",
            x + source_left,
            y + source_top,
        )

    def _animate_preview(self, old_photo, new_photo):
        self._cancel_animation()
        self.thumb_button.configure(state="disabled")
        started = time.monotonic()
        duration = 0.8
        frame_interval = 40

        def animate():
            progress = min(1.0, (time.monotonic() - started) / duration)
            frame = self._compose_wipe(old_photo, new_photo, progress)
            self._draw_preview(frame)
            if progress < 1:
                self.animation_id = self.root.after(frame_interval, animate)
            else:
                self.animation_id = None
                self._show_photo(new_photo)
                self._update_thumbnail()

        animate()

    def _cancel_animation(self):
        if self.animation_id:
            self.root.after_cancel(self.animation_id)
            self.animation_id = None

    def _update_thumbnail(self):
        if not hasattr(self, "thumb_button"):
            return
        other_photo = (
            self.original_photo
            if self.showing_encrypted
            else self.encrypted_photo
        )
        if (
            not other_photo
            or not self.original_photo
            or not self.encrypted_photo
        ):
            self.preview_canvas.itemconfigure(
                self.thumb_window, state="hidden"
            )
            self.thumb_button.configure(state="disabled")
            return

        self.thumbnail_photo = self._fit_photo(other_photo, 88, 88)
        label = "Original" if self.showing_encrypted else "Encrypted"
        self.thumb_button.configure(
            image=self.thumbnail_photo,
            text=label,
            compound="top",
            state="normal",
        )
        self.preview_canvas.coords(
            self.thumb_window,
            self.preview_canvas.winfo_width() - 12,
            self.preview_canvas.winfo_height() - 12,
        )
        self.preview_canvas.itemconfigure(self.thumb_window, state="normal")

    def _toggle_preview(self):
        if (
            self.animation_id
            or not self.original_photo
            or not self.encrypted_photo
        ):
            return
        current = self.display_photo
        if self.showing_encrypted:
            self.showing_encrypted = False
            target = self.original_photo
        else:
            self.showing_encrypted = True
            target = self.encrypted_photo
        self._animate_preview(current, target)

    def _encrypt(self):
        path = self.encrypt_path.get()
        passphrase = self.encrypt_key.get()
        if not path:
            self.encrypt_status.set("Choose an image first.")
            return
        if not 12 <= len(passphrase) <= 1024:
            self.encrypt_status.set(
                "Use a key between 12 and 1024 characters."
            )
            return

        self.encrypted_container = None
        self.encrypted_png = None
        self.save_container_button.configure(state="disabled")
        self.save_png_button.configure(state="disabled")

        def operation():
            image_path = Path(path)
            if image_path.stat().st_size > MAX_IMAGE_BYTES:
                raise MergenError("Images must be 10 MB or smaller.")
            with image_path.open("rb") as source:
                image_data = source.read(MAX_IMAGE_BYTES + 1)
            container = encrypt_image(image_data, image_path.name, passphrase)
            return container, container_to_png(container)

        self._run_worker(
            self.encrypt_button,
            self.encrypt_status,
            "Encrypting locally...",
            operation,
            self._encrypted,
        )

    def _encrypted(self, result):
        self.encrypted_container, self.encrypted_png = result
        self.save_container_button.configure(state="normal")
        self.save_png_button.configure(state="normal")
        self.encrypt_status.set(
            "Encrypted. Keep the .mrg file for reliable recovery."
        )
        old_photo = self.original_photo
        self.encrypted_photo = self._load_photo_data(self.encrypted_png)
        self.showing_encrypted = True
        if self.encrypted_photo:
            self._animate_preview(old_photo, self.encrypted_photo)
        else:
            self._show_placeholder("Encrypted image is ready to save.")
        self._update_thumbnail()

    def _save_container(self):
        if not self.encrypted_container:
            return
        source = Path(self.encrypt_path.get())
        path = filedialog.asksaveasfilename(
            title="Save encrypted image",
            initialdir=str(source.parent),
            initialfile=source.stem + ".mrg",
            defaultextension=".mrg",
            filetypes=(("MERGEN encrypted image", "*.mrg"),),
        )
        if path:
            self._save_file(
                path, self.encrypted_container, self.encrypt_status
            )

    def _save_png(self):
        if not self.encrypted_png:
            return
        source = Path(self.encrypt_path.get())
        path = filedialog.asksaveasfilename(
            title="Save noisy PNG avatar",
            initialdir=str(source.parent),
            initialfile=source.stem + "-encrypted.png",
            defaultextension=".png",
            filetypes=(("PNG image", "*.png"),),
        )
        if path:
            self._save_file(path, self.encrypted_png, self.encrypt_status)

    def _decrypt(self):
        path = self.decrypt_path.get()
        passphrase = self.decrypt_key.get()
        if not path:
            self.decrypt_status.set("Choose an encrypted file first.")
            return
        if not 12 <= len(passphrase) <= 1024:
            self.decrypt_status.set(
                "Enter the same key used to encrypt this image."
            )
            return

        self.decrypted_image = None
        self.save_decrypted_button.configure(state="disabled")

        def operation():
            encrypted_path = Path(path)
            max_size = MAX_CONTAINER_BYTES + 1024 * 1024
            if encrypted_path.stat().st_size > max_size:
                raise MergenError(
                    "The selected file is larger than this app supports."
                )
            with encrypted_path.open("rb") as source:
                encrypted = source.read(max_size + 1)
            if len(encrypted) > max_size:
                raise MergenError(
                    "The selected file is larger than this app supports."
                )
            if encrypted_path.suffix.lower() == ".png":
                encrypted = png_to_container(encrypted)
            filename, image_data, used_fallback = (
                decrypt_image_or_fallback(encrypted, passphrase)
            )
            return (
                filename,
                image_data,
                container_to_png(encrypted),
                used_fallback,
            )

        self._run_worker(
            self.decrypt_button,
            self.decrypt_status,
            "Decrypting locally...",
            operation,
            self._decrypted,
        )

    def _decrypted(self, result):
        filename, image_data, encrypted_png, used_fallback = result
        self.decrypted_image = filename, image_data
        self.save_decrypted_button.configure(state="normal")
        if used_fallback:
            self.decrypt_status.set(f"Decryption result: {filename}")
        else:
            self.decrypt_status.set(f"Decrypted: {filename}")

        self.encrypted_photo = self._load_photo_data(encrypted_png)
        self.original_photo = self._load_photo_data(image_data)
        self.showing_encrypted = False
        if self.original_photo and self.encrypted_photo:
            self._animate_preview(self.encrypted_photo, self.original_photo)
        elif self.original_photo:
            self._show_photo(self.original_photo)
            self._update_thumbnail()
        elif self.encrypted_photo:
            self.showing_encrypted = True
            self._show_photo(self.encrypted_photo)
            self.decrypt_status.set(
                "Decrypted; this image format cannot be previewed "
                "without extra libraries."
            )
            self._update_thumbnail()
        else:
            self._show_placeholder(
                "Decrypted. Save the original image to view it."
            )

    def _save_decrypted(self):
        if not self.decrypted_image:
            return
        filename, image_data = self.decrypted_image
        path = filedialog.asksaveasfilename(
            title="Save decrypted image",
            initialfile=filename,
            defaultextension=Path(filename).suffix,
            filetypes=(
                ("Original image", "*" + Path(filename).suffix),
                ("All files", "*.*"),
            ),
        )
        if path:
            self._save_file(path, image_data, self.decrypt_status)

    def _save_file(self, path, data, status):
        try:
            with open(path, "wb") as output:
                output.write(data)
        except OSError as error:
            status.set(f"Could not save file: {error}")
            return
        status.set(f"Saved: {Path(path).name}")

    def _run_worker(self, button, status, busy_text, operation, on_success):
        if self.busy:
            return
        self.busy = True
        button.configure(state="disabled")
        status.set(busy_text)

        def work():
            try:
                result = operation()
            except (MergenError, OSError, MemoryError, zlib.error) as error:
                self.root.after(
                    0,
                    lambda error=error: self._finish_error(
                        button, status, error
                    ),
                )
                return
            self.root.after(
                0,
                lambda result=result: self._finish_success(
                    button, on_success, result
                ),
            )

        threading.Thread(target=work, daemon=True).start()

    def _finish_error(self, button, status, error):
        self.busy = False
        button.configure(state="normal")
        status.set(str(error))

    def _finish_success(self, button, callback, result):
        self.busy = False
        button.configure(state="normal")
        callback(result)

    def _on_preview_resize(self, event):
        self.preview_canvas.coords(
            self.thumb_window, event.width - 12, event.height - 12
        )
        if not self.animation_id:
            self._redraw_current_preview()
            self._update_thumbnail()


def main():
    root = tk.Tk()
    MergenApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
