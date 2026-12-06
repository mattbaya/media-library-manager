# Media Library Manager

A comprehensive, enterprise-grade Python application for managing large media libraries. Designed for users running Plex Media Server or similar media center applications, this tool provides deep analysis, batch processing, automated organization, subtitle management, cloud backup integration, and robust security features.

---

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage](#usage)
  - [Main Menu Options](#main-menu-options)
  - [Analysis & Reports](#analysis--reports)
  - [Video Processing](#video-processing)
  - [Subtitle Management](#subtitle-management)
  - [Organization & Cleanup](#organization--cleanup)
  - [File Management](#file-management)
  - [Backup & Sync](#backup--sync)
  - [Settings](#settings)
- [Configuration](#configuration)
  - [Folder Configuration](#folder-configuration)
  - [Language Preferences](#language-preferences)
  - [TMDB Integration](#tmdb-integration)
- [Database Architecture](#database-architecture)
- [Security Features](#security-features)
- [Utility Scripts](#utility-scripts)
- [Directory Structure](#directory-structure)
- [Workflow Recommendations](#workflow-recommendations)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)

---

## Overview

Media Library Manager is an all-in-one solution for maintaining, organizing, and optimizing media libraries. Whether you have hundreds or tens of thousands of video files, this tool provides the analysis and automation capabilities needed to keep your library healthy, properly named, and efficiently stored.

The application uses a SQLite database for metadata caching, enabling instant queries and incremental scanning that dramatically speeds up repeated operations. It integrates with external tools like FFmpeg for video processing, subliminal for subtitle downloading, and rclone for cloud backup.

### Why Use Media Library Manager?

- **Performance**: SQLite caching means operations on large libraries complete in seconds instead of hours
- **Plex Compatibility**: Built-in naming compliance checks and auto-rename features for Plex Media Server
- **Comprehensive Analysis**: Detailed health checks, storage analytics, and quality breakdowns
- **Batch Processing**: Handle thousands of files with configurable batch sizes and parallel processing
- **Security First**: Enterprise-grade security with input validation, SQL injection prevention, and path traversal protection
- **Cloud Ready**: Full rclone integration for backup to any cloud provider

---

## Key Features

### Analysis & Monitoring
- **Background Analysis**: Comprehensive library scanning with visual progress bars
- **Incremental Scanning**: Only analyzes new/modified files using SQLite cache
- **Database Status Display**: Main menu shows cached file count and last scan time
- **Library Health Check**: Identifies issues like naming problems, missing subtitles, oversized files
- **Storage Analytics**: Disk usage analysis, growth predictions, and detailed breakdowns by category and quality
- **Smart Recommendations**: Prioritized action lists based on analysis findings

### Video Processing
- **Resolution Conversion**: Convert videos to 1080p or 720p using FFmpeg with H.264/AAC encoding
- **Quality-Based Processing**: Target videos by resolution (4K, 1440p, 1080p, 720p, SD)
- **Codec Conversion**: Batch convert between video codecs
- **Database-Powered Scanning**: Resolution scanning uses cached metadata for instant results

### Subtitle Management
- **Subtitle Detection**: Check for external (.srt, .sub, .ass) and embedded subtitles
- **Bulk Download**: Download missing English subtitles using subliminal with parallel processing
- **Language Cleanup**: Configure preferred languages and remove unwanted subtitle files
- **Progress Tracking**: Live progress bars during subtitle operations

### Organization & Cleanup
- **Plex Naming Compliance**: Check and auto-fix file names to match Plex conventions
- **Smart Organization**: Organize files into proper folder structures
- **Duplicate Detection**: Find potential duplicate videos by name similarity and file size
- **Quick Fixes**: Automated cleanup of system files (.DS_Store, Thumbs.db) and empty folders
- **TMDB Integration**: Manual file correction with movie/TV database lookup for accurate naming

### File Management
- **TV Show Management**: Delete entire TV shows with confirmation
- **Individual File Deletion**: Select and delete specific video files
- **Authorization Control**: Strict validation prevents operations on unauthorized directories

### Backup & Sync
- **rclone Integration**: Full support for any rclone-configured remote
- **Backup Operations**: Copy media to cloud storage with progress tracking
- **Sync Operations**: Keep cloud storage synchronized with local library
- **Remote Management**: Configure and manage rclone remotes from within the app

### Performance & Security
- **Rate Limiting**: Prevents DoS through excessive operations
- **Input Validation**: All user input sanitized and validated
- **SQL Injection Prevention**: Parameterized queries throughout
- **Path Traversal Protection**: Comprehensive path validation
- **Symlink Attack Prevention**: TOCTOU protection with atomic operations
- **Audit Logging**: Security events logged for monitoring

---

## Requirements

### System Requirements
- **Operating System**: macOS, Linux, or Windows with Python support
- **Python**: 3.8 or higher
- **Storage**: Sufficient space for SQLite database (typically <100MB for libraries with 100K+ files)
- **Memory**: 512MB minimum, 2GB+ recommended for large libraries

### Required Dependencies

| Dependency | Purpose | Installation |
|------------|---------|--------------|
| Python 3.x | Core runtime | Pre-installed on most systems |
| FFmpeg | Video analysis and conversion | `brew install ffmpeg` (macOS, Apple Silicon Homebrew at `/opt/homebrew`) or `apt install ffmpeg` (Linux) |
| SQLite | Database (built into Python) | No additional install needed |

### Optional Dependencies

| Dependency | Purpose | Installation |
|------------|---------|--------------|
| requests | TMDB API integration | `pip install requests` |
| subliminal | Subtitle downloading | `pip install subliminal` |
| rclone | Cloud backup/sync | `brew install rclone` (macOS) or [rclone.org](https://rclone.org/install/) |

---

## Installation

### 1. Clone or Download the Repository

```bash
git clone https://github.com/yourusername/media-library-manager.git
cd media-library-manager
```

### 2. Install Python Dependencies

```bash
pip install requests subliminal
```

### 3. Install System Dependencies

**macOS (using Homebrew):**
```bash
brew install ffmpeg rclone
```

**Ubuntu/Debian:**
```bash
sudo apt update
sudo apt install ffmpeg
# For rclone, follow instructions at https://rclone.org/install/
```

**Windows:**
- Download FFmpeg from [ffmpeg.org](https://ffmpeg.org/download.html) and add to PATH
- Download rclone from [rclone.org](https://rclone.org/downloads/)

### 4. Configure Media Path (Optional)

By default, the application looks for media at `/Volumes/media/Video`. To change this, edit the `base_path` parameter when running the application or modify the default in `media_manager.py`.

### 5. Verify Installation

```bash
python media_manager.py
```

If successful, you'll see the main menu with database status information.

---

## Quick Start

1. **Run the application:**
   ```bash
   python media_manager.py
   ```

2. **First-time setup - Run Background Analysis (Option 1):**
   - This scans your entire library and populates the SQLite database
   - Progress is displayed in real-time
   - Upon completion, you'll receive recommendations based on findings

3. **Review recommendations and take action:**
   - The analysis will suggest actions like converting oversized videos, downloading subtitles, or fixing naming issues
   - Use the corresponding menu options to address each recommendation

4. **Regular maintenance:**
   - Run incremental analysis periodically to catch new files
   - Use Quick Fixes (Option 16) for routine cleanup

---

## Usage

### Main Menu Options

The application presents a comprehensive menu organized by category:

```
📺 Media Library Manager
============================================================
Base Path: /Volumes/media/Video
Database Status: 📊 15,234 files in database
Last Scan: 2 hour(s) ago

🎯 RECOMMENDED FIRST STEP:
1. Background Analysis & Recommendations

📊 ANALYSIS & REPORTS:
2. Inventory all video files
3. List conversion candidates (>1080p)
4. Top 10 TV shows by size
5. Top 10 individual video files
6. Library Health Check
7. Storage Analytics

🔧 VIDEO PROCESSING:
8. Convert videos to 1080p
9. Convert videos to 720p
10. Batch Operations

📝 SUBTITLES:
11. Check for videos without English subtitles
12. Download English subtitles
13. Subtitle Language Settings & Cleanup

🗂️  ORGANIZATION & CLEANUP:
14. Smart Organization
15. Find Duplicate Videos
16. Quick Fixes
17. Manual File Correction (TMDB Lookup)

🗑️  FILE MANAGEMENT:
18. Delete TV show
19. Delete video file

☁️  BACKUP & SYNC:
20. Backup & Sync (rclone)

⚙️  SETTINGS:
21. Configure Scan Folders

0. Exit
```

---

### Analysis & Reports

#### Option 1: Background Analysis & Recommendations
The most important feature for new users. This performs a comprehensive scan of your library:
- Analyzes all video files for resolution, codec, duration, and size
- Checks for subtitle availability (external and embedded)
- Identifies naming issues for Plex compatibility
- Generates prioritized recommendations
- Caches all metadata in SQLite for instant future queries

**After analysis completes**, you'll see an action menu with options to:
- Convert videos that exceed quality thresholds
- Download missing subtitles
- Fix naming issues
- View detailed reports

#### Option 2: Inventory All Video Files
Lists all video files in your library with details including:
- File path and name
- File size
- Resolution
- Codec information

#### Option 3: List Conversion Candidates
Shows videos that exceed 1080p resolution and may be candidates for conversion to save storage space. Uses cached database data for instant results.

#### Option 4: Top 10 TV Shows by Size
Displays the TV shows consuming the most storage space, useful for identifying which shows to prioritize for conversion or deletion.

#### Option 5: Top 10 Individual Video Files
Shows the largest individual video files in your library.

#### Option 6: Library Health Check
Comprehensive health report including:
- Total file count and size
- Files with naming issues
- Files missing subtitles
- Quality distribution
- Codec distribution
- Recommended actions

#### Option 7: Storage Analytics
Detailed storage analysis including:
- Total library size and file count
- Category breakdown (Movies, TV, etc.)
- Quality breakdown (4K, 1080p, 720p, SD)
- Average file size
- Growth predictions (if historical data available)
- Export to JSON and text reports

---

### Video Processing

#### Option 8: Convert Videos to 1080p
Converts videos higher than 1080p resolution to 1080p using FFmpeg:
- Uses H.264 video codec with CRF 23 quality
- Uses AAC audio codec at 128kbps
- Original files are renamed with `-CONVERTED` suffix
- Progress displayed during conversion

#### Option 9: Convert Videos to 720p
Same as above but converts to 720p resolution, useful for saving more storage space.

#### Option 10: Batch Operations
Advanced menu for bulk operations:
- **Codec conversion operations**: Convert between video codecs
- **Quality-based operations**: Target files by resolution tier
- **File management operations**: Bulk file operations
- **Subtitle batch operations**: Bulk subtitle processing
- **Metadata operations**: Update cached metadata
- **Custom selection operations**: Define custom criteria for batch processing

---

### Subtitle Management

#### Option 11: Check for Videos Without English Subtitles
Scans your library to identify videos that:
- Have no external subtitle files
- Have no embedded English subtitles
- Uses cached data for instant results

#### Option 12: Download English Subtitles
Downloads missing English subtitles using the subliminal library:
- Parallel processing (configurable, default 8 concurrent downloads)
- Progress bar showing download status
- Automatic matching to video files
- Supports multiple subtitle sources

#### Option 13: Subtitle Language Settings & Cleanup
Manage subtitle preferences:
- Configure preferred languages to keep
- Remove subtitle files in unwanted languages
- View current language settings
- Parallel processing for cleanup operations

---

### Organization & Cleanup

#### Option 14: Smart Organization
Submenu for Plex-compatible organization:
1. **Check Plex naming compliance**: Scan for files not following Plex naming conventions
2. **Auto-rename movies**: Rename movies to `Movie Title (Year).ext` format
3. **Auto-rename TV shows**: Rename episodes to `Show Name - S##E## - Episode Title.ext` format
4. **Organize files into proper folders**: Move files into appropriate directory structures
5. **Fix season folder structure**: Ensure TV shows have proper season folders
6. **Move subtitles to match video files**: Organize subtitle files alongside their videos

#### Option 15: Find Duplicate Videos
Detects potential duplicates using:
- Filename similarity matching
- File size comparison
- Reports duplicates for manual review

#### Option 16: Quick Fixes
Automated cleanup operations:
- Remove system files (.DS_Store, Thumbs.db, desktop.ini)
- Remove Apple double files (._*)
- Clean up empty folders
- Remove sample and trailer files (small files with "sample" or "trailer" in name)

#### Option 17: Manual File Correction (TMDB Lookup)
For files that automatic renaming can't handle:
- Search TMDB (The Movie Database) for correct title and year
- Preview the corrected filename
- Apply the correction
- Requires free TMDB API key (get one at https://www.themoviedb.org/settings/api)

---

### File Management

#### Option 18: Delete TV Show
Safely delete an entire TV show:
- Paginated list of all TV shows
- Search functionality
- Confirmation required before deletion
- Displays size to be freed

#### Option 19: Delete Video File
Delete individual video files:
- Browse or search for files
- Preview file details before deletion
- Confirmation required

---

### Backup & Sync

#### Option 20: Backup & Sync (rclone)
Cloud backup integration using rclone:
- **List configured remotes**: View available rclone remotes
- **Create new remote**: Configure new cloud storage
- **Test remote connection**: Verify remote is accessible
- **Backup library**: Copy files to remote with progress tracking
- **Sync library**: Synchronize remote with local (two-way or one-way)
- **View remote contents**: Browse files on remote storage

Supports all rclone remotes including:
- Google Drive
- Amazon S3
- Dropbox
- OneDrive
- Backblaze B2
- And many more...

---

### Settings

#### Option 21: Configure Scan Folders
Manage which folders are scanned:
- Add custom folders with movie or TV type designation
- Toggle folders on/off
- Remove folders from scanning
- Reset to default (Movies & TV)

This allows you to include additional folders like "80s Movies", "Classic TV", "Kids Movies" etc.

---

## Configuration

### Folder Configuration

The application uses a folder configuration system stored in the SQLite database. By default, it scans:
- `Movies/` - as movie content
- `TV/` - as TV show content

You can add additional folders using Option 21 (Configure Scan Folders), specifying whether each folder contains movies or TV shows. This affects:
- How files are analyzed
- What naming conventions are applied
- How content is organized

### Language Preferences

Configure subtitle language preferences in Option 13:
- Default preferred languages: `en`, `eng`, `english`
- You can add or remove languages
- Cleanup operations will remove subtitles in non-preferred languages

Settings are stored in `.media-manager/settings.json`:
```json
{
  "preferred_languages": ["en", "eng", "english"],
  "max_parallel_downloads": 8,
  "tmdb_api_key": "your_api_key_here"
}
```

### TMDB Integration

For manual file correction (Option 17), you need a free TMDB API key:

1. Create an account at [themoviedb.org](https://www.themoviedb.org/signup)
2. Go to Settings > API
3. Request an API key (free for personal use)
4. Enter the key when prompted in the application

The API key is stored locally in your settings file.

---

## Database Architecture

The application uses SQLite for persistent storage, located at `.media-manager/media_library.db` within your media directory.

### Tables

#### video_files
Stores metadata for all scanned video files:
| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER | Primary key |
| file_path | TEXT | Absolute file path (unique) |
| relative_path | TEXT | Path relative to base directory |
| filename | TEXT | File name only |
| file_size | INTEGER | Size in bytes |
| file_modified | REAL | Modification timestamp |
| last_scanned | REAL | When file was last analyzed |
| width | INTEGER | Video width in pixels |
| height | INTEGER | Video height in pixels |
| duration | REAL | Duration in seconds |
| codec | TEXT | Video codec (e.g., h264, hevc) |
| bitrate | INTEGER | Video bitrate |
| framerate | REAL | Frames per second |
| has_external_subs | BOOLEAN | Has .srt/.sub/.ass files |
| has_embedded_subs | BOOLEAN | Has embedded subtitles |
| subtitle_languages | TEXT | Detected subtitle languages |
| naming_issues | TEXT | Detected naming problems |
| needs_conversion | BOOLEAN | Flagged for conversion |
| conversion_reason | TEXT | Why conversion is needed |
| checksum | TEXT | File checksum for integrity |

#### analysis_sessions
Tracks analysis runs:
| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER | Primary key |
| timestamp | REAL | When analysis ran |
| total_files | INTEGER | Files in library |
| files_analyzed | INTEGER | Files processed |
| duration_seconds | REAL | How long analysis took |
| recommendations | TEXT | JSON recommendations |
| status | TEXT | completed/failed/interrupted |

#### folder_config
Stores folder scanning configuration:
| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER | Primary key |
| folder_path | TEXT | Absolute folder path (unique) |
| folder_type | TEXT | 'movies' or 'tv' |
| enabled | BOOLEAN | Whether to scan this folder |
| last_updated | REAL | Last configuration change |

#### manual_corrections
Stores TMDB-based corrections:
| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER | Primary key |
| original_file_path | TEXT | Original file location |
| original_filename | TEXT | Original file name |
| corrected_title | TEXT | Corrected title |
| corrected_year | INTEGER | Corrected year |
| media_type | TEXT | 'movie' or 'tv' |
| tmdb_id | INTEGER | TMDB database ID |
| tmdb_title | TEXT | Title from TMDB |
| tmdb_year | INTEGER | Year from TMDB |
| correction_date | REAL | When correction was made |
| applied | BOOLEAN | Whether correction was applied |

### Database Security

The database is protected with:
- Secure file permissions (0600 - owner read/write only)
- Parameterized queries to prevent SQL injection
- Foreign key constraints enabled
- Secure delete mode (overwrites deleted data)
- Memory-only temp storage (no disk temp files)

---

## Security Features

Media Library Manager implements enterprise-grade security:

### Input Validation
- All user input is validated with strict alphanumeric checks
- Menu choices limited to valid numeric ranges
- File paths sanitized before use

### Command Injection Prevention
- All subprocess calls use argument arrays (no shell=True)
- FFmpeg paths validated before use
- rclone remotes validated against allowlist

### SQL Injection Prevention
- All database queries use parameterized statements
- No string concatenation in SQL queries
- Input sanitization before database operations

### Path Traversal Protection
- Paths resolved to absolute paths
- Symlinks blocked by default
- Parent directory references (..) rejected
- All paths validated against base directory

### Rate Limiting
- Maximum operations per minute enforced
- Command execution rate limited (100ms between commands)
- Concurrent command limit (default: 3)
- Failed operation tracking with lockout

### DoS Protection
- Maximum files per scan: 100,000
- Maximum directories per scan: 10,000
- Maximum directory depth: 20
- Maximum items in memory: 50,000

### Audit Logging
Security events are logged to `security_audit.log`:
- Unauthorized access attempts
- Failed operations
- Rate limit violations
- Configuration changes

---

## Utility Scripts

In addition to the main application, several utility scripts are included:

### quick_scan.py
Fast scan for common issues without deep analysis:
```bash
python quick_scan.py [optional_path]
```
Checks for:
- System files (.DS_Store, Thumbs.db)
- Sample/trailer files
- Files marked as converted

### quick_fixes.py
Automated cleanup operations:
```bash
python quick_fixes.py
```
Performs:
- System file removal
- Empty folder cleanup
- Sample file removal (files <100MB with "sample" or "trailer" in name)

### targeted_cleanup.py
Directory-specific cleanup:
```bash
python targeted_cleanup.py [directory]
```

### convert.py
Legacy standalone video converter:
```bash
python convert.py
```
Converts videos >2GB or >1080p to 1080p MP4 with H.264/AAC.

### scan_and_convert.py
Batch conversion for >1080p videos:
```bash
python scan_and_convert.py
```

### mountsmb.sh
Mount network media drive (macOS):
```bash
./mountsmb.sh
```
Set `SMB_USERNAME`, `SMB_PASSWORD` and `SMB_HOST` in your environment before running it (the script reads them; nothing is hard-coded). Note that `mount volume` can show a macOS login dialog if the credentials are rejected.

On an always-on Mac, a LaunchAgent that re-checks the mount every few minutes and remounts it (reading the password from the keychain, not from a file) avoids manual remounts.

### TV/trim-nightly-talk-shows.sh
Automated cleanup of old talk show recordings:
```bash
./TV/trim-nightly-talk-shows.sh
```
Deletes recordings older than 7 days.

---

## Directory Structure

```
/Volumes/media/Video/                 # Root media library (configurable)
├── Movies/                           # Movie files
├── TV/                               # TV show directories
│   ├── Show Name/
│   │   ├── Season 01/
│   │   │   ├── Show Name - S01E01.mkv
│   │   │   └── Show Name - S01E01.srt
│   │   └── Season 02/
│   └── ...
├── Kids Movies/                      # Additional content folders
├── Christmas/
├── Music Videos/
├── Personal/                         # Excluded from media operations
├── HalloweenFX/
├── Misc/
├── .media-manager/                   # Application data
│   ├── media_library.db              # SQLite database
│   └── settings.json                 # User configuration
├── security_audit.log                # Security event log
└── analysis_report_YYYYMMDD.json     # Generated reports
```

---

## Workflow Recommendations

### First-Time Setup
1. Ensure FFmpeg is installed and in your PATH
2. Run `python media_manager.py`
3. Select Option 1 (Background Analysis)
4. Wait for the full library scan to complete
5. Review recommendations and take action on high-priority items

### Regular Maintenance (Weekly)
1. Run incremental analysis (Option 1 - only scans new/changed files)
2. Run Quick Fixes (Option 16) to clean up system files
3. Check for videos without subtitles (Option 11)
4. Review storage analytics (Option 7)

### Before Adding New Content
1. Ensure files follow Plex naming conventions
2. Use Option 14 (Smart Organization) > Check Plex naming compliance
3. Use auto-rename features if needed

### Storage Optimization
1. Review Top 10 TV shows by size (Option 4)
2. Review Top 10 individual files (Option 5)
3. Convert 4K content to 1080p if not needed (Option 8)
4. Consider 720p conversion for less important content (Option 9)

### Cloud Backup (Monthly)
1. Configure rclone remote (Option 20 > Create new remote)
2. Test remote connection
3. Run backup operation
4. Verify backup completed successfully

---

## Troubleshooting

### "Base path does not exist"
The default media path `/Volumes/media/Video` is not accessible. Either:
- Mount your media drive using `./mountsmb.sh` or manually
- Modify the `base_path` in `media_manager.py`

### "FFmpeg not found"
FFmpeg is required for video analysis and conversion:
```bash
# macOS
brew install ffmpeg

# Ubuntu/Debian
sudo apt install ffmpeg

# Verify installation
ffmpeg -version
```

### "subliminal not found" / Subtitle download fails
Install the subliminal package:
```bash
pip install subliminal
```

### "Permission denied" errors
The application needs read/write access to:
- Your media directory
- The `.media-manager` subdirectory
- Files being converted/renamed

Check permissions with:
```bash
ls -la /Volumes/media/Video/
```

### Database corruption
If the database becomes corrupted:
1. Back up `.media-manager/media_library.db`
2. Delete the database file
3. Run the application - a new database will be created
4. Run Background Analysis to repopulate

### Slow analysis
First-time analysis of large libraries can take hours. Subsequent scans use cached data and are much faster. To speed up first scan:
- Ensure fast network connection if using network storage
- Consider scanning subsets using folder configuration

### Rate limit exceeded
The application limits operations to prevent system overload. If you see rate limit messages:
- Wait a few minutes before retrying
- Reduce batch sizes for large operations

---

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Code Style
- Follow PEP 8 guidelines
- Include docstrings for all functions
- Add input validation for new features
- Use parameterized queries for database operations

### Security
- Never use `shell=True` in subprocess calls
- Always validate and sanitize user input
- Use parameterized queries for all SQL
- Log security-relevant events

---

## License

This project is provided as-is for personal use. See the LICENSE file for details.

---

## Acknowledgments

- [FFmpeg](https://ffmpeg.org/) - Video processing
- [subliminal](https://github.com/Diaoul/subliminal) - Subtitle downloading
- [rclone](https://rclone.org/) - Cloud storage integration
- [TMDB](https://www.themoviedb.org/) - Movie and TV metadata
- [Plex](https://www.plex.tv/) - Media server inspiration for naming conventions
