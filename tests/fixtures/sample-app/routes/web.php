<?php

use App\Http\Controllers\OrderController;
use Illuminate\Support\Facades\Route;

Route::get('/', fn () => view('home'));
Route::post('/login', [AuthController::class, 'login']);

// Missing auth: anyone can delete orders
Route::delete('/orders/{id}', [OrderController::class, 'destroy']);

Route::middleware('auth')->group(function () {
    Route::post('/orders', [OrderController::class, 'store']);
    Route::put('/orders/{id}', [OrderController::class, 'update']);
});

Route::post('/profile', [ProfileController::class, 'update'])->middleware('auth');
