"""
api/routers/items.py
--------------------
Example router showing how to protect every route with the standard
authentication dependency.

Copy this pattern for each resource in your service. Every mutating route
should also authorize the caller's roles against the resource (RBAC) before
acting.
"""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict

from api.auth_deps import UserIdentity, get_current_user

router = APIRouter(prefix="/items", tags=["items"])


class Item(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Optional[str] = None
    name: str
    description: Optional[str] = None
    allowed_roles: Optional[List[str]] = None


class ItemCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: Optional[str] = None
    allowed_roles: Optional[List[str]] = None


# In-memory store for the template example only.
_items: dict[str, Item] = {}


@router.get("", response_model=List[Item])
async def list_items(user: UserIdentity = Depends(get_current_user)):
    """List items visible to the caller's roles."""
    return [
        item
        for item in _items.values()
        if not item.allowed_roles or any(r in user.roles for r in item.allowed_roles)
    ]


@router.post("", response_model=Item, status_code=status.HTTP_201_CREATED)
async def create_item(
    payload: ItemCreate,
    user: UserIdentity = Depends(get_current_user),
):
    """Create an item. The caller is recorded as the owner."""
    item = Item(
        id=str(len(_items) + 1),
        name=payload.name,
        description=payload.description,
        allowed_roles=payload.allowed_roles or user.roles,
    )
    _items[item.id] = item
    return item


@router.get("/{item_id}", response_model=Item)
async def get_item(
    item_id: str,
    user: UserIdentity = Depends(get_current_user),
):
    """Get a single item if the caller's roles are authorized."""
    item = _items.get(item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Item not found")
    if item.allowed_roles and not any(r in user.roles for r in item.allowed_roles):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
    return item


@router.delete("/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_item(
    item_id: str,
    user: UserIdentity = Depends(get_current_user),
):
    """Delete an item (engineer+ role required as an example RBAC gate)."""
    if "engineer" not in user.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="engineer role required to delete items",
        )
    if item_id not in _items:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Item not found")
    del _items[item_id]
