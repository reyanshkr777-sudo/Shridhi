
import 'dotenv/config'
import express from 'express'
import { MongoClient } from 'mongodb'
import multer from 'multer'
import { v2 as cloudinary } from 'cloudinary'
import { CloudinaryStorage } from 'multer-storage-cloudinary'
import path from 'node:path'
import crypto from 'node:crypto'
import cors from 'cors'
import { rateLimit } from 'express-rate-limit'
import jwt from 'jsonwebtoken'
import cookieParser from 'cookie-parser'

const app = express()
const port = Number(process.env.PORT || 3000)
const mongoUri = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27018'
const jwtSecret = process.env.JWT_SECRET
const isProduction = process.env.NODE_ENV === 'production'
const adminPin = process.env.ADMIN_PIN

if (!jwtSecret || jwtSecret.length < 32) {
    console.error('Fatal: JWT_SECRET must be set and at least 32 characters long.')
    process.exit(1)
}

const allowedOrigins = (process.env.CORS_ORIGINS || 'http://localhost:3000')
    .split(',')
    .map(origin => origin.trim())
    .filter(Boolean)

app.set('trust proxy', 1)
app.disable('x-powered-by')

app.use(cors({
    origin(origin, callback) {
        if (!origin || allowedOrigins.includes(origin)) return callback(null, true)
        callback(new Error('Origin is not allowed'))
    },
    credentials: true
}))

app.use(express.json({ limit: '32kb' }))
app.use(cookieParser())

const publicLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 100,
    message: { errormessage: 'Too many requests. Please try again later.' },
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    skipSuccessfulRequests: true
})

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    message: { errormessage: 'Too many attempts. Please try again later.' },
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    skipSuccessfulRequests: true
})

app.use(publicLimiter)

const includedPaths = new Set([
    '.webm', '.png', '.jpg', '.jpeg', '.jfif', '.doc', '.docx', '.pdf'
])

const client = new MongoClient(mongoUri, {
    serverSelectionTimeoutMS: 10000,
    maxPoolSize: 20
})

let collection
let employeeRecord

async function start() {
    try {
        await client.connect()
        const db = client.db(process.env.MONGODB_DATABASE || 'shrdhi')
        collection = db.collection('clientSupport')
        employeeRecord = db.collection('Username-Password')

        await db.command({ ping: 1 })
        console.log('Connected to MongoDB.')

        const server = app.listen(port, '0.0.0.0', () => {
            console.log(`Server listening on port ${port}`)
        })

        const shutdown = async signal => {
            console.log(`Received ${signal}. Shutting down gracefully.`)
            server.close(async () => {
                await client.close()
                process.exit(0)
            })
        }

        process.on('SIGTERM', () => shutdown('SIGTERM'))
        process.on('SIGINT', () => shutdown('SIGINT'))

    } catch (error) {
        await client.close().catch(() => {})
        console.error(
            'Fatal: Could not start server.',
            error instanceof Error ? error.message : 'Unknown startup error'
        )
        process.exit(1)
    }
}

function isNonEmptyString(value, maxLength = 255) {
    return typeof value === 'string' &&
        value.trim().length > 0 &&
        value.length <= maxLength
}async function verifyCaptcha(req, res, next) {
    try {
        const secret = process.env.RECAPTCHA_SECRET_KEY;
        const token = req.get('X-Captcha-Token');

        if (!secret) {
            console.error('RECAPTCHA_SECRET_KEY is not configured');

            return res.status(503).json({
                errormessage: 'CAPTCHA verification is unavailable.'
            });
        }

        if (!isNonEmptyString(token, 10000)) {
            return res.status(400).json({
                errormessage: 'Please complete the CAPTCHA.'
            });
        }

        const response = await fetch(
            'https://www.google.com/recaptcha/api/siteverify',
            {
                method: 'POST',
                headers: {
                    'Content-Type':
                        'application/x-www-form-urlencoded'
                },
                body: new URLSearchParams({
                    secret,
                    response: token
                })
            }
        );

        if (!response.ok) {
            throw new Error('Google verification service unavailable');
        }

        const result = await response.json();

        const allowedHostnames = [
            'shridhi-consultancy.netlify.app',
            'localhost',
            '127.0.0.1'
        ];

        if (
            result.success !== true ||
            !allowedHostnames.includes(result.hostname)
        ) {
            return res.status(403).json({
                errormessage: 'CAPTCHA verification failed. Please try again.'
            });
        }

        next();

    } catch (error) {
        console.error('CAPTCHA verification error:', error.message);

        return res.status(503).json({
            errormessage: 'Unable to verify CAPTCHA. Please try again.'
        });
    }
}

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex')
    const derivedKey = crypto.scryptSync(password, salt, 64)
    return `scrypt$${salt}$${derivedKey.toString('hex')}`
}

function verifyPassword(password, storedPassword) {
    if (typeof storedPassword !== 'string') return false

    if (storedPassword.startsWith('scrypt$')) {
        const [, salt, encodedKey] = storedPassword.split('$')
        if (!salt || !encodedKey) return false

        const expected = Buffer.from(encodedKey, 'hex')
        if (expected.length !== 64) return false

        const actual = crypto.scryptSync(password, salt, 64)
        return crypto.timingSafeEqual(actual, expected)
    }

    const actual = Buffer.from(password)
    const expected = Buffer.from(storedPassword)

    return actual.length === expected.length &&
        crypto.timingSafeEqual(actual, expected)
}

function requireAuth(req, res, next) {
    const authHeader = req.headers.authorization

    const token = authHeader?.startsWith('Bearer ')
        ? authHeader.slice(7)
        : req.cookies?.auth_token

    if (!token) {
        return res.status(401).json({ errormessage: 'Unauthorized' })
    }

    try {
        const payload = jwt.verify(token, jwtSecret, {
            algorithms: ['HS256'],
            issuer: 'gstdost'
        })

        if (!isNonEmptyString(payload.username, 100)) {
            return res.status(401).json({ errormessage: 'Unauthorized' })
        }

        req.user = payload
        next()

    } catch {
        return res.status(401).json({ errormessage: 'Session expired' })
    }
}

cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET
})

const storage = new CloudinaryStorage({
    cloudinary,
    params: async (req, file) => {
        const extension = path.extname(file.originalname).toLowerCase()

        const isAudioBlob = extension === '' &&
            (file.mimetype === 'audio/webm' || file.mimetype === 'video/webm')

        return {
            folder: 'shridhi-uploads',
            resource_type: 'auto',
            public_id: `${crypto.randomUUID()}${isAudioBlob ? '.webm' : ''}`
        }
    }
})

const upload = multer({
    storage,
    limits: { fileSize: 10 * 1024 * 1024, files: 6 },

    fileFilter(req, file, cb) {
        const extension = path.extname(file.originalname).toLowerCase()

        const allowedMimeTypes = new Set([
            'application/pdf',
            'application/msword',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            'image/png',
            'image/jpeg',
            'video/webm',
            'audio/webm'
        ])

        const isAudioBlob = extension === '' &&
            (file.mimetype === 'audio/webm' || file.mimetype === 'video/webm')

        if ((includedPaths.has(extension) || isAudioBlob) &&
            allowedMimeTypes.has(file.mimetype)) {
            cb(null, true)
        } else {
            cb(new multer.MulterError('LIMIT_UNEXPECTED_FILE', file.fieldname))
        }
    }
})

const formFields = upload.fields([
    { name: 'documents' },
    { name: 'audio', maxCount: 1 }
])

async function cleanupUploadedFiles(filesObj) {
    if (!filesObj) return

    const allFiles = [
        ...(filesObj.documents || []),
        ...(filesObj.audio || [])
    ]

    for (const file of allFiles) {
        if (file.filename) {
            await cloudinary.uploader.destroy(
                file.filename,
                { resource_type: 'auto' }
            ).catch(() => {})
        }
    }
}

app.post('/form/data', authLimiter,verifyCaptcha, formFields, async (req, res, next) => {
    try {
        const { name, phone, service, email, query } = req.body

        if (
            !isNonEmptyString(name, 100) ||
            !isNonEmptyString(phone, 30) ||
            !isNonEmptyString(service, 100) ||
            !isNonEmptyString(query, 5000) ||
            (email !== undefined &&
                (typeof email !== 'string' || email.length > 254))
        ) {
            await cleanupUploadedFiles(req.files)
            return res.status(400).json({ errormessage: 'Invalid form data' })
        }

        const documents = (req.files?.documents || []).map(file => ({
            url: file.path,
            originalName: path.basename(file.originalname),
            mimeType: file.mimetype
        }))

        const audio = (req.files?.audio || []).map(file => ({
            url: file.path,
            originalName: path.basename(file.originalname),
            mimeType: file.mimetype
        }))

        await collection.insertOne({
            name: name.trim(),
            phone: phone.trim(),
            email: typeof email === 'string' ? email.trim() : '',
            service: service.trim(),
            query: query.trim(),
            document: documents,
            audio
        })

        res.status(201).json({ message: 'Successfully stored' })

    } catch (error) {
        await cleanupUploadedFiles(req.files)
        next(error)
    }
})

app.post('/login-page', authLimiter, async (req, res, next) => {
    try {
        const { username, password } = req.body

        if (
            !isNonEmptyString(username, 100) ||
            !isNonEmptyString(password, 256)
        ) {
            return res.status(400).json({ errormessage: 'Invalid credentials' })
        }

        const account = await employeeRecord.findOne({
            username: username.trim()
        })

        if (!account || !verifyPassword(password, account.password)) {
            return res.status(401).json({
                errormessage: 'Invalid username or password'
            })
        }

        if (!account.password?.startsWith('scrypt$')) {
            await employeeRecord.updateOne(
                { _id: account._id },
                { $set: { password: hashPassword(password) } }
            )
        }

        const token = jwt.sign(
            { username: account.username },
            jwtSecret,
            {
                algorithm: 'HS256',
                expiresIn: '8h',
                issuer: 'gstdost'
            }
        )

res.cookie('auth_token', token, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 8 * 60 * 60 * 1000,
    path: '/'
});

        res.status(200).json({
            message: 'Verification successful',
            redirectTo: '/client-support.html'
        })

    } catch (error) {
        next(error)
    }
})

app.post('/getData', requireAuth, authLimiter, async (req, res, next) => {
    try {
        const data = await collection.find(
            {},
            { projection: { _id: 0 } }
        ).toArray()

        res.status(200).json({ mongodData: data })

    } catch (error) {
        next(error)
    }
})

app.post('/logout', (req, res) => {
    res.clearCookie('auth_token', {
        httpOnly: true,
        secure: isProduction,
        sameSite: isProduction ? 'none' : 'lax',
        path: '/'
    })

    res.status(200).json({ message: 'Logged out' })
})

app.post('/input/check', authLimiter, async (req, res) => {
    res.status(200).json({ UsernameAlreadyExist: false })
})

app.post('/new/account', authLimiter, async (req, res, next) => {
    try {
        const { username, password, pin } = req.body

        if (!adminPin) {
            return res.status(503).json({
                errormessage: 'Account creation PIN is not configured'
            })
        }

        const expectedPin = Buffer.from(adminPin)
        const receivedPin = Buffer.from(typeof pin === 'string' ? pin : '')

        if (
            !/^[A-Za-z0-9]{6}$/.test(adminPin) ||
            receivedPin.length !== expectedPin.length ||
            !crypto.timingSafeEqual(receivedPin, expectedPin)
        ) {
            return res.status(401).json({
                errormessage: 'Invalid authorization PIN'
            })
        }

        if (
            !isNonEmptyString(username, 100) ||
            !isNonEmptyString(password, 256) ||
            password.length < 12
        ) {
            return res.status(400).json({
                errormessage: 'Username and a 12-character password are required'
            })
        }

        const normalizedUsername = username.trim()

        if (await employeeRecord.findOne({ username: normalizedUsername })) {
            return res.status(409).json({
                errormessage: 'Username already exists'
            })
        }

        await employeeRecord.insertOne({
            username: normalizedUsername,
            password: hashPassword(password)
        })

        res.status(201).json({ message: 'Account added' })

    } catch (error) {
        if (error?.code === 11000) {
            return res.status(409).json({
                errormessage: 'Username already exists'
            })
        }

        next(error)
    }
})

app.post('/password/reset/request', authLimiter, async (req, res, next) => {
    try {
        const { username } = req.body

        if (isNonEmptyString(username, 100)) {
            const account = await employeeRecord.findOne({
                username: username.trim()
            })

            if (account) {
                const token = crypto.randomBytes(32).toString('base64url')

                await employeeRecord.updateOne(
                    { _id: account._id },
                    {
                        $set: {
                            resetTokenHash: crypto.createHash('sha256')
                                .update(token).digest('hex'),
                            resetTokenExpiresAt: new Date(
                                Date.now() + 15 * 60 * 1000
                            )
                        }
                    }
                )
            }
        }

        res.status(200).json({
            message: 'If the account exists, a reset process has been initiated.'
        })

    } catch (error) {
        next(error)
    }
})

app.post('/password/reset/confirm', authLimiter, async (req, res, next) => {
    try {
        const { username, token, password } = req.body

        if (
            !isNonEmptyString(username, 100) ||
            !isNonEmptyString(token, 256) ||
            !isNonEmptyString(password, 256) ||
            password.length < 12
        ) {
            return res.status(400).json({
                errormessage: 'Invalid reset data'
            })
        }

        const tokenHash = crypto.createHash('sha256')
            .update(token).digest('hex')

        const account = await employeeRecord.findOne({
            username: username.trim(),
            resetTokenHash: tokenHash,
            resetTokenExpiresAt: { $gt: new Date() }
        })

        if (!account) {
            return res.status(400).json({
                errormessage: 'Reset token is invalid or expired'
            })
        }

        await employeeRecord.updateOne(
            { _id: account._id },
            {
                $set: { password: hashPassword(password) },
                $unset: {
                    resetTokenHash: '',
                    resetTokenExpiresAt: ''
                }
            }
        )

        res.status(200).json({
            message: 'Password updated successfully'
        })

    } catch (error) {
        next(error)
    }
})

app.post('/new/password', (req, res) => {
    res.status(410).json({
        errormessage: 'This endpoint is retired. Use the secure password reset flow.'
    })
})

app.use((error, req, res, next) => {
    if (error instanceof multer.MulterError) {
        const message = error.code === 'LIMIT_FILE_SIZE'
            ? 'Uploaded file is too large'
            : 'Invalid file upload'

        return res.status(400).json({ errormessage: message })
    }

    if (error?.message === 'Origin is not allowed') {
        return res.status(403).json({
            errormessage: 'Origin is not allowed'
        })
    }

    console.error(
        'Request failed:',
        error instanceof Error ? error.message : 'Unknown error'
    )

    res.status(500).json({
        errormessage: 'An unexpected server error occurred'
    })
})

await start()
