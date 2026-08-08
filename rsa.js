// ============================================================
// Tolera License Generator
// RSA-PSS / PKCS#8
// Compatible with Tolera Python License Verifier
// ============================================================

const PRIVATE_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCGXdvCiVun/e/o
4JZAa4mEh8OlqQWAHu9R2prvDZm68chMqsWxNtbErumTECM1SuzbB2gHhvnIozN8
hsVJah0H9AE9Q1GzEfQCDI/odBcbaZ7xy38KMiTPeGKyZfxpz7nLe20TRPZI48BJ
QkY+nLpHNtEyooX+u+uMl7ninzbyBv/CJGBXft8ZN4o8rrrDTC9qr0Awgmp7m+lJ
hLYaJVkfLDbufOvtzldg4J4Ss0yKd0dFDy3yQFeK0z4Dy9b7NsTUucIjYSD+2Kjd
FmlNRbyaKeAeJODmubUs4lc/7XKi7ofMHQDkO9ymbUjqgNN4u4rWOBh39mzoRRL1
0BUhVWsJAgMBAAECggEABIBP2KSK7KB8A/EEc4rEB/ZXhRI5wBJOjy9Ls1Wr2FiE
brYQqphqftsDBzVPj/fZ4gIC4lqraDpjDYlDF2vNu8AZC7J4lznoctT1JrLp5Gto
GClKe5QqXxq6iAeqL6jA7H/utjTVlnjuY9M2Vh9gZFBCAehcz7JqUwgbrED2wXTo
ZBoCr1ZgaeKIBGWWsE2IXbV5HqjnSnPKRoJDd+tggPJ1qNEdZ8DYg6tQnaNY6lSp
Xb9a7biPTkQsajif3ChpzzsTCyqybyQRR/TXRBPRvt8CsW1EI5U80dCsFVBwIL43
KwM9OSuoXbddMVgm+DEfl8bHzYG8+X1ABlCSHDMesQKBgQC5itkvk1T8xWVU83fM
HJ/O9kkbqAEqyDZRhrKKXia+1Dp+MfY5QU9Y4Vfw/mwc20/6qUKsACGDb8Jrjaq6
btMneJynPnxWTjW1XiPXwmDF2Rghu5OoSZ4+y7XM5rjn3QuHALM1whB4paTjytYc
znEvBUGHz+hHUJ2MojRuDE4huQKBgQC5ZA6WAtsGgefcASy9ItJK2FGLDAWsZJFW
LNHLZdeKHDCuL32IfjQ6sEZloqgCnsG7u8Gzf6U8eiizNE5zkMOQf0JXvQLiIvtC
R13RkCGzjaQnA/3G6HUyK2ubJ9hZSs4HkKaPgXfzoqz5dYF3joNiQ/WjN2zdorSi
313cchh70QKBgFLVJATTV5vJXGXCk/bxyH6TASxxoqPA4k8fPVH8mnuTL9Hq6CvD
dnMNlz8ltopjdp9HNVaocE3HdRqjEldM5sO2WulnQgcdv2iK8KGAS8fIFbfpkBAP
XbBXLYCeeGo7CsxoiZk0XDogaS6w/Um6+FivlgPV07MS0GNafuGqaK8xAoGAXFoK
phHgF9rIrKDtL37UMTKXVGP1w44JlFsZW3BtMcCfQ3Ym28K6s+2x89lWRo/dRG7g
rFFO99SGx9arqggYU7gBTYG7mPkCH187zjQ1haNufX0Qg3CzSP22SgFMVhbckYou
XtiI75Y/ArnVd8BHlMDz8Y2frrzprSUGNdWkerECgYEAm9a/D0PYaFINrVxBjWaC
fZTjVNfdWFkdPkNWn2LJtPA8fp8fZZVwoiJ/kvoCUirc2FJ+Bhv+cothrrSSFVvc
ZcNUq9MJfadyYw551G7jTtrmGXglkqJDJvaKB66YJ8sAv2JoLIOkfiGTRuYykEec
2OgFn26Y5dULFaN+pFAIAkM=
-----END PRIVATE KEY-----
`;


// ============================================================
// PEM -> ArrayBuffer
// ============================================================

function pemToArrayBuffer(pem) {

    const base64 = pem
        .replace(/-----BEGIN PRIVATE KEY-----/g, "")
        .replace(/-----END PRIVATE KEY-----/g, "")
        .replace(/\s/g, "");

    if (!base64) {
        throw new Error("Private key is empty.");
    }

    const binary = atob(base64);

    const bytes = new Uint8Array(
        binary.length
    );

    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }

    return bytes.buffer;
}


// ============================================================
// Import PKCS#8 RSA Private Key
// ============================================================

async function importPrivateKey() {

    const keyData =
        pemToArrayBuffer(
            PRIVATE_KEY_PEM
        );

    return await crypto.subtle.importKey(
        "pkcs8",
        keyData,
        {
            name: "RSA-PSS",
            hash: "SHA-256"
        },
        false,
        ["sign"]
    );
}


// ============================================================
// ArrayBuffer -> Base64
// ============================================================

function arrayBufferToBase64(buffer) {

    const bytes =
        new Uint8Array(buffer);

    let binary = "";

    const chunkSize = 0x8000;

    for (
        let i = 0;
        i < bytes.length;
        i += chunkSize
    ) {

        const chunk =
            bytes.subarray(
                i,
                Math.min(
                    i + chunkSize,
                    bytes.length
                )
            );

        binary += String.fromCharCode(
            ...chunk
        );
    }

    return btoa(binary);
}


// ============================================================
// RSA-PSS Sign
// ============================================================

async function signPayload(payload) {

    const privateKey =
        await importPrivateKey();

    const encoder =
        new TextEncoder();

    const data =
        encoder.encode(payload);

    const signature =
        await crypto.subtle.sign(
            {
                name: "RSA-PSS",
                saltLength: 32
            },
            privateKey,
            data
        );

    return arrayBufferToBase64(
        signature
    );
}


// ============================================================
// Python-compatible sorted JSON
//
// Equivalent to:
//
// json.dumps(data, sort_keys=True)
//
// IMPORTANT:
// Python default separators are:
// ", " and ": "
//
// So we intentionally keep spaces.
// ============================================================

function createSortedPayload(data) {

    const keys =
        Object.keys(data).sort();

    const parts = [];

    for (const key of keys) {

        parts.push(
            JSON.stringify(key) +
            ": " +
            JSON.stringify(data[key])
        );
    }

    return `{${parts.join(", ")}}`;
}


// ============================================================
// ISO timestamp with 6-digit microseconds
//
// Python example:
//
// 2026-08-07T15:17:30.688830
//
// JavaScript only gives milliseconds,
// so we append 3 additional digits.
// ============================================================

function createPythonCompatibleTimestamp(
    date
) {

    const iso =
        date.toISOString();

    // Remove trailing Z
    const withoutZ =
        iso.replace("Z", "");

    // Example:
    // 2026-08-07T15:17:30.688

    // Add 3 digits to make:
    // 2026-08-07T15:17:30.688000

    return withoutZ + "000";
}


// ============================================================
// Calculate expiration
// ============================================================

function calculateExpiration(
    licenseType
) {

    // --------------------------------------------------------
    // Unlimited
    // --------------------------------------------------------

    if (
        licenseType === "unlimited"
    ) {

        return null;
    }


    const daysMap = {

        "1day": 1,

        "30days": 30,

        "90days": 90,

        "180days": 180

    };


    const days =
        daysMap[licenseType];


    if (!days) {

        throw new Error(
            "Invalid license duration."
        );
    }


    const date =
        new Date();

    date.setDate(
        date.getDate() + days
    );


    return createPythonCompatibleTimestamp(
        date
    );
}


// ============================================================
// Convert UI duration to Tolera license type
// ============================================================

function getLicenseType(
    duration
) {

    // 1 Day = Trial
    if (duration === "1day") {
        return "trial";
    }


    // All paid durations = Standard
    if (
        duration === "30days" ||
        duration === "90days" ||
        duration === "180days"
    ) {

        return "standard";
    }


    // Unlimited
    if (
        duration === "unlimited"
    ) {

        return "standard";
    }


    throw new Error(
        "Invalid license duration."
    );
}


// ============================================================
// Create License
// ============================================================

async function createLicense(
    machineId,
    duration
) {

    if (!machineId) {

        throw new Error(
            "Machine ID is required."
        );
    }


    const type =
        getLicenseType(
            duration
        );


    const expire =
        calculateExpiration(
            duration
        );


    // --------------------------------------------------------
    // IMPORTANT
    //
    // This is the data that gets signed.
    // DO NOT add signature here.
    // --------------------------------------------------------

    const data = {

        expire: expire,

        machine_id:
            machineId.trim(),

        type:
            type

    };


    // --------------------------------------------------------
    // Canonical payload
    // --------------------------------------------------------

    const payload =
        createSortedPayload(
            data
        );


    console.log(
        "License payload:",
        payload
    );


    // --------------------------------------------------------
    // RSA-PSS signature
    // --------------------------------------------------------

    const signature =
        await signPayload(
            payload
        );


    // --------------------------------------------------------
    // Final license
    // --------------------------------------------------------

    const license = {

        type:
            data.type,

        machine_id:
            data.machine_id,

        expire:
            data.expire,

        signature:
            signature

    };


    return license;
}


// ============================================================
// Download License
// ============================================================

function downloadLicense(
    license,
    filename
) {

    const content =
        JSON.stringify(
            license,
            null,
            4
        );


    const blob =
        new Blob(
            [content],
            {
                type:
                    "application/json"
            }
        );


    const url =
        URL.createObjectURL(
            blob
        );


    const a =
        document.createElement(
            "a"
        );


    a.href =
        url;

    a.download =
        filename;


    document.body.appendChild(
        a
    );


    a.click();


    a.remove();


    setTimeout(
        () => {

            URL.revokeObjectURL(
                url
            );

        },
        1000
    );
}


// ============================================================
// Generate License
// ============================================================

async function generateLicense() {

    try {

        const machineElement =
            document.getElementById(
                "machineId"
            );


        const durationElement =
            document.getElementById(
                "licenseType"
            );


        if (!machineElement) {

            throw new Error(
                "Machine ID field not found."
            );
        }


        if (!durationElement) {

            throw new Error(
                "License duration field not found."
            );
        }


        const machineId =
            machineElement
                .value
                .trim();


        const duration =
            durationElement.value;


        if (!machineId) {

            alert(
                "Please enter Machine ID."
            );

            machineElement.focus();

            return;
        }


        const license =
            await createLicense(
                machineId,
                duration
            );


        console.log(
            "Generated license:",
            license
        );


        const filename =
            `tolera-${duration}.lic`;


        downloadLicense(
            license,
            filename
        );


        const status =
            document.getElementById(
                "status"
            );


        if (status) {

            status.textContent =
                "License generated successfully.";
        }


    } catch (error) {

        console.error(
            "License generation failed:",
            error
        );


        alert(
            "Failed to generate license:\n\n" +
            error.message
        );
    }
}


// ============================================================
// Button Event
// ============================================================

document.addEventListener(
    "DOMContentLoaded",
    () => {

        const button =
            document.getElementById(
                "generateBtn"
            );


        if (!button) {

            console.error(
                "Generate button not found."
            );

            return;
        }


        button.addEventListener(
            "click",
            generateLicense
        );

    }
);