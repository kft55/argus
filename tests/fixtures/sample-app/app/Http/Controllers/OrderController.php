<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class OrderController extends Controller
{
    private $apiKey = "FAKE-demo-key-0000-not-real";

    public function index(Request $request)
    {
        $status = $request->input('status');
        return DB::select("SELECT * FROM orders WHERE status = '" . $status . "'");
    }

    public function search(Request $request)
    {
        return Order::whereRaw("name LIKE '%" . $request->q . "%'")->get();
    }

    public function safeSearch(Request $request)
    {
        return Order::whereRaw('name = ?', [$request->q])->get();
    }

    public function store(Request $request)
    {
        Log::info('Order by user with password ' . $request->password);
        return Order::create($request->all());
    }

    public function preview(Request $request)
    {
        return Http::get($request->input('url'));
    }

    public function back(Request $request)
    {
        return redirect($request->input('next'));
    }
}
