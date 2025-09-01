# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is a Python project named "casbin-contas" that implements a modular architecture with four main business domains: auth, authorization, user, and organization. The project uses Poetry for dependency management and follows Domain-Driven Design (DDD) principles with Clean Architecture patterns.

## Project Structure

The codebase follows a modular monolithic architecture with clear separation of concerns:

```
src/
└── modules/
    ├── auth/           # Authentication module
    ├── authorization/  # Authorization/permissions module  
    ├── user/          # User management module
    └── organization/  # Organization management module
```

Each module follows the same layered architecture:
- `domain/` - Business logic and entities
- `application/` - Use cases and application services
- `infrastructure/` - External concerns (databases, APIs, etc.)
- `presentation/` - Controllers, views, and API endpoints

## Development Commands

Since this project uses Poetry but no poetry.lock file exists yet, basic commands would be:

```bash
# Install dependencies
poetry install

# Run the application (when implemented)
poetry run python -m src

# Run tests (when test framework is added)
poetry run pytest

# Lint code (when linting tools are added)
poetry run ruff check src/
poetry run black src/

# Type checking (when mypy is added)
poetry run mypy src/
```

## Architecture Notes

- The project implements a modular monolithic structure where each business domain (auth, authorization, user, organization) is encapsulated in its own module
- Each module follows Clean Architecture with distinct layers for domain logic, application services, infrastructure, and presentation
- The separation between `auth` (authentication) and `authorization` (permissions/access control) suggests this may integrate with Casbin for policy-based access control
- Currently the modules contain only empty `__init__.py` files, indicating this is a project skeleton ready for implementation

## Key Considerations

- When adding new features, follow the existing modular structure
- Implement business logic in the domain layer
- Keep infrastructure concerns separate from business logic
- Use the application layer for orchestrating use cases
- Place API endpoints and controllers in the presentation layer