document.querySelectorAll(".reveal-button").forEach((button) => {
    button.addEventListener("click", () => {
        const value = button.parentElement.querySelector(".password-value");
        const isVisible = value.textContent !== "••••••••••";
        value.textContent = isVisible ? "••••••••••" : value.dataset.password;
        button.textContent = isVisible ? "Göster" : "Gizle";
        button.setAttribute("aria-label", isVisible ? "Parolayı göster" : "Parolayı gizle");
    });
});

document.querySelectorAll(".copy-button").forEach((button) => {
    button.addEventListener("click", async () => {
        const password = button.closest("tr").querySelector(".password-value").dataset.password;
        try {
            await navigator.clipboard.writeText(password);
            button.textContent = "Kopyalandı";
            window.setTimeout(() => { button.textContent = "Kopyala"; }, 1400);
        } catch {
            button.textContent = "Kopyalanamadı";
        }
    });
});

document.querySelectorAll(".delete-form").forEach((form) => {
    form.addEventListener("submit", (event) => {
        if (!window.confirm("Bu kaydı silmek istiyor musun?")) event.preventDefault();
    });
});

const generator = document.querySelector("#password-generator");
if (generator) {
    const lengthInput = generator.querySelector("#password-length");
    const lengthOutput = generator.querySelector("#password-length-output");
    const result = generator.querySelector("#generated-password");
    const status = generator.querySelector("#generator-status");
    const copyButton = generator.querySelector("#copy-generated-password");
    const ambiguousCharacters = new Set("0O1lI|".split(""));
    const characterSets = [
        { selector: "#include-lowercase", characters: "abcdefghijklmnopqrstuvwxyz" },
        { selector: "#include-uppercase", characters: "ABCDEFGHIJKLMNOPQRSTUVWXYZ" },
        { selector: "#include-numbers", characters: "0123456789" },
        { selector: "#include-symbols", characters: "!@#$%^&*()-_=+[]{};:,.?/" },
    ];

    function secureIndex(maximum) {
        const bytes = new Uint8Array(1);
        const limit = Math.floor(256 / maximum) * maximum;
        do {
            crypto.getRandomValues(bytes);
        } while (bytes[0] >= limit);
        return bytes[0] % maximum;
    }

    function shuffle(values) {
        for (let index = values.length - 1; index > 0; index -= 1) {
            const swapIndex = secureIndex(index + 1);
            [values[index], values[swapIndex]] = [values[swapIndex], values[index]];
        }
        return values;
    }

    function generatePassword() {
        const excludeAmbiguous = generator.querySelector("#exclude-ambiguous").checked;
        const selectedSets = characterSets
            .filter(({ selector }) => generator.querySelector(selector).checked)
            .map(({ selector, characters }) => {
                const filteredCharacters = excludeAmbiguous
                    ? [...characters].filter((character) => !ambiguousCharacters.has(character)).join("")
                    : characters;
                return { selector, characters: filteredCharacters };
            })
            .filter(({ characters }) => characters.length > 0);

        if (selectedSets.length === 0) {
            result.value = "";
            copyButton.disabled = true;
            status.textContent = "En az bir karakter türü seç.";
            return;
        }

        const length = Number(lengthInput.value);
        const combinedCharacters = selectedSets.map(({ characters }) => characters).join("");
        const passwordCharacters = selectedSets.map(({ characters }) => characters[secureIndex(characters.length)]);
        while (passwordCharacters.length < length) {
            passwordCharacters.push(combinedCharacters[secureIndex(combinedCharacters.length)]);
        }

        result.value = shuffle(passwordCharacters).join("");
        copyButton.disabled = false;
        status.textContent = "Yeni parola hazır.";
    }

    lengthInput.addEventListener("input", () => {
        lengthOutput.value = lengthInput.value;
        lengthOutput.textContent = lengthInput.value;
        generatePassword();
    });

    generator.querySelectorAll("input[type=checkbox]").forEach((input) => {
        input.addEventListener("change", generatePassword);
    });
    generator.querySelector("#generate-password").addEventListener("click", generatePassword);
    copyButton.addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(result.value);
            status.textContent = "Panoya kopyalandı.";
        } catch {
            status.textContent = "Kopyalama başarısız oldu.";
        }
    });

    generatePassword();
}
